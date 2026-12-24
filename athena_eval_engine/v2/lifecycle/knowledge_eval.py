"""知识记忆使用评价 — 程序统计 + LLM 叙述。

每个任务（一次评测）一份评价，四段式：
- ①总貌：case 级数字（程序算死）
- ②帮上忙的：取回且推理引用且推动结论的访问明细
- ③掉链子的：A/C/D/E/G 分桶明细（各自指向不同责任方）
- ④任务级结论：LLM 基于程序数字写，输入指纹缓存保稳定

口径（与看板/demo 一致）：
- 统计单位 = case × 链（mining/verification 各算一个 case-branch 单元，
  归入该链的 agent_type；跨 agent 合计 = 各 agent 单元数之和）。
- case 级聚合规则：同一 case-branch 内多次知识访问，任一次满足即计入
  分子（X 有成功有失败 → 算成功）。
- 去查率 = 去查 / 需要查；用上率 = 用上 / 需要查（分母同为「需要查」，
  领导只需记一个分母）。
- 勾稽不变量：用上 = 帮忙 + 误导；去查 = 用上 + 查了没用；
  需要查 = 去查 + 没去查。
- 断点/桶计数与 lifecycle 报告 cause_summary 同源（都来自 RCA 的
  l0_l7_breakpoints），仅展示粒度不同。
- NA 契约：需要查 = 0 时比率输出 None（reason_code=NO_VALID_DENOMINATOR），
  不输出 0。

防假约束：
- 数字全部程序统计，LLM 只引用不计算；
- ②③明细的 query/returned 原文来自 RCA 断点字段，可回溯 session；
- LLM 叙述按输入指纹缓存（同数字同输出），失败时只保留程序数字。
"""
from __future__ import annotations

import gzip
import hashlib
import json
import os
import re

from ..infra import llm as llm_mod
from ..infra.log_util import log

# ── 常量 ──────────────────────────────────────────────

#: 评价缓存版本（prompt/结构变更时递增，旧缓存自动失效）
_KE_CACHE_VERSION = 1

#: 统计口径版本（v2：去查/用上等分子只在 l1_need=true 的单元内计数，
#: 修复"不需要知识但主动查了"的单元把去查率顶到 >100% 的问题；
#: 落库/回填带此版本，版本不符自动重算）
STATS_VERSION = 2

#: 桶定义：③掉链子的分桶 → 责任方说明（展示用）
BUCKET_LABELS = {
    "A": "该查没查 → 修 agent 查询习惯",
    "C": "查了没得 → 修知识库内容",
    "D": "查询不聚焦/链路 → 修查询生成",
    "E": "查到没用上 → 修 agent 引用习惯",
    "F": "用了没推动 → 核实知识呈现效果",
    "G": "知识误导 → 清知识库脏数据",
}

_NARRATIVE_PROMPT = """你是 Athena 测评平台的知识记忆使用评价撰写者。

下面是一次漏洞挖掘评测中，各 agent 使用知识库/记忆的真实统计数据（程序
统计，不可修改）。你的任务是写评价文字：任务级结论 + 每个 agent 一句话
评价。

硬约束：
- 必须引用给出的数字（比率、条数），不得编造或改写任何数字。
- 只能基于给出的桶对比下判断，不得引入外部假设。
- 逐任务措辞必须不同：数字和桶分布不同，结论的侧重点就不同。
- 禁止通用套话（如"总体良好，仍有提升空间"这类放之四海皆准的句子）。
- 每条评价 1-3 句，直说问题在哪、该修什么。
- 只返回 JSON。

输入数据：
{data}

输出 JSON schema：
{
  "task_conclusion": "2-4 句任务级结论，数字嵌在句子里",
  "agent_lines": {"<agent_type>": "1-2 句该 agent 的评价"}
}
"""


# ── 工具 ──────────────────────────────────────────────

def _flag(v) -> bool | None:
    """L 级字段归一：true/false 字符串或布尔 → bool；其他 → None。"""
    if isinstance(v, bool):
        return v
    s = str(v or "").strip().lower()
    if s == "true":
        return True
    if s == "false":
        return False
    return None


def _rate(num: int, den: int) -> float | None:
    """比率：分母 0 → None（NA 契约，不输出 0）。"""
    return round(num / den, 4) if den > 0 else None


def _clip(s, n: int = 400) -> str:
    """明细原文展示截断（仅展示层；不截断进 LLM 的统计数字）。"""
    text = str(s or "").strip()
    return text if len(text) <= n else text[:n] + "…"


# ── 程序统计 ──────────────────────────────────────────

def _classify_kp(kp: dict) -> str | None:
    """单条断点 → ②③桶分类（与 cause_code 同源判定）。

    Returns:
        helped / misled / F / C / D / E / A / None

    勾稽：用上 = 帮忙 + 误导 + 未推动(F)；查了没用 = C/D/E；
    没去查 = A。
    """
    l1 = _flag(kp.get("l1_need"))
    l2 = _flag(kp.get("l2_initiated"))
    l6 = _flag(kp.get("l6_used"))
    l7 = str(kp.get("l7_influenced") or "").strip().lower()
    cause = str(kp.get("cause_code") or "").strip().upper()

    if l6 is True:
        # 用上了：按效果三分
        if l7 == "negative" or cause == "G":
            return "misled"
        if l7 == "positive":
            return "helped"
        return "F"  # 用了但未判推动效果（cause F 同源）
    if l1 is True and l2 is not True:
        return "A"
    if l2 is True:
        # 查了但没用上：按 cause_code 分桶
        if cause == "C":
            return "C"
        if cause == "D":
            return "D"
        if cause in ("A", "B"):
            return None
        l5 = _flag(kp.get("l5_retrieved"))
        if cause == "E":
            return "E"
        return "E" if l5 is True else "C"
    return None


def _agent_of(case: dict, branch: dict, fallback: str) -> str:
    """case-branch 单元归属的 agent_type。"""
    at = str(branch.get("agent_type") or "").strip()
    if at:
        return at
    return str(fallback or "").strip() or "unknown"


def build_knowledge_eval_stats(
    root_cause_results: list[dict],
    annotation_skipped_count: int = 0,
) -> dict:
    """从 RCA 结果构建知识记忆评价的程序统计部分（①②③，无 LLM 叙述）。

    Args:
        root_cause_results: RootCauseAnalyzer.analyze() 输出（FP/FN case）。
        annotation_skipped_count: 标注不足跳过根因分析的 case 数（基座注）。

    Returns:
        {
          "coverage": {...},          # 基座说明
          "agents": {agent_type: {
              "units": N, "need": N, "visited": N, "used": N,
              "helped": N, "misled": N, "not_used": N, "not_initiated": N,
              "visited_rate": r|None, "used_rate": r|None,
              "buckets": {"A": n, "C": n, "D": n, "E": n, "G": n},
              "details": {bucket: [{case_id, vuln_title, query,
                                    returned, session_id, breakpoint}]},
          }},
          "overall": {...同 agents 单层结构, 无 details},
        }
    """
    agents: dict[str, dict] = {}
    analyzed_units = 0

    def _unit(agent: str) -> dict:
        return agents.setdefault(agent, {
            "units": 0, "need": 0, "visited": 0, "used": 0,
            "helped": 0, "misled": 0, "neutral": 0,
            "not_used": 0, "not_initiated": 0,
            "buckets": {k: 0 for k in BUCKET_LABELS},
            "details": {k: [] for k in list(BUCKET_LABELS) + ["helped", "misled"]},
        })

    for case in root_cause_results or []:
        case_id = str(case.get("case_id") or "")
        vuln_title = str(case.get("vuln_title") or "")
        for branch_key, fallback in (("mining", case.get("agent_type")),
                                     ("verification", "")):
            branch = case.get(branch_key) or {}
            if not branch:
                continue
            agent = _agent_of(case, branch, str(fallback or ""))
            bps = branch.get("l0_l7_breakpoints") or []
            if not bps:
                # 无断点也计入单元（分析过但没产出知识判定）
                u = _unit(agent)
                u["units"] += 1
                analyzed_units += 1
                continue

            need = visited = used = helped = misled = neutral = False
            u = _unit(agent)
            u["units"] += 1
            analyzed_units += 1

            for kp in bps:
                if not isinstance(kp, dict):
                    continue
                if _flag(kp.get("l1_need")) is True:
                    need = True
                if _flag(kp.get("l2_initiated")) is True:
                    visited = True
                if _flag(kp.get("l6_used")) is True:
                    used = True
                bucket = _classify_kp(kp)
                if bucket is None:
                    continue
                if bucket == "helped":
                    helped = True
                elif bucket == "misled":
                    misled = True
                elif bucket == "F":
                    neutral = True
                if bucket in ("helped", "misled"):
                    u["details"][bucket].append({
                        "case_id": case_id,
                        "vuln_title": vuln_title,
                        "query": _clip(kp.get("query_content")),
                        "returned": _clip(kp.get("returned_content")),
                        "session_id": str(kp.get("session_id") or ""),
                        "breakpoint": str(kp.get("breakpoint") or ""),
                    })
                else:
                    u["buckets"][bucket] = u["buckets"].get(bucket, 0) + 1
                    u["details"][bucket].append({
                        "case_id": case_id,
                        "vuln_title": vuln_title,
                        "query": _clip(kp.get("query_content")),
                        "returned": _clip(kp.get("returned_content")),
                        "session_id": str(kp.get("session_id") or ""),
                        "breakpoint": str(kp.get("breakpoint") or ""),
                    })

            # 分子只在 need=true 的单元内计数（v2 口径）：不需要知识却
            # 主动查了的单元（over-query）不进分子，保证
            # need = visited + not_initiated、visited = used + not_used
            # 两条勾稽严格成立、比率 ≤ 100%。
            if need:
                u["need"] += 1
                if visited:
                    u["visited"] += 1
                if used:
                    u["used"] += 1
                if helped:
                    u["helped"] += 1
                if misled:
                    u["misled"] += 1
                if neutral:
                    u["neutral"] += 1
                if not visited:
                    u["not_initiated"] += 1
                elif not used:
                    u["not_used"] += 1

    # 全零 agent（旧数据无 agent_type 的验证链等）不进评价，避免噪音行
    agents = {at: u for at, u in agents.items()
              if (u["need"] or u["visited"] or u["used"])}

    # 比率 + overall
    for u in agents.values():
        u["visited_rate"] = _rate(u["visited"], u["need"])
        u["used_rate"] = _rate(u["used"], u["need"])
        if u["need"] == 0:
            u["na_reason"] = "NO_VALID_DENOMINATOR"

    overall = _sum_agents(agents)

    return {
        "coverage": {
            "analyzed_cases": len(root_cause_results or []),
            "analyzed_units": analyzed_units,
            "annotation_skipped": int(annotation_skipped_count or 0),
            "note": ("基于进入根因分析的 case；标注不足跳过的 FP 不在内"
                     "（见 skipped_cases）"),
        },
        "agents": agents,
        "overall": overall,
    }


def _sum_agents(agents: dict[str, dict]) -> dict:
    """跨 agent 合计（不含 details）。"""
    total = {k: 0 for k in ("units", "need", "visited", "used",
                            "helped", "misled", "neutral",
                            "not_used", "not_initiated")}
    buckets = {k: 0 for k in BUCKET_LABELS}
    for u in agents.values():
        for k in total:
            total[k] += int(u.get(k) or 0)
        for k in buckets:
            buckets[k] += int((u.get("buckets") or {}).get(k) or 0)
    total["visited_rate"] = _rate(total["visited"], total["need"])
    total["used_rate"] = _rate(total["used"], total["need"])
    total["buckets"] = buckets
    if total["need"] == 0:
        total["na_reason"] = "NO_VALID_DENOMINATOR"
    return total


def merge_knowledge_eval_stats(stats_list: list[dict]) -> dict:
    """看板聚合：多份评测的统计合并（数字相加，details 不合并）。

    用于按 (project, task) 取最新评测后的跨任务 agent 级聚合。
    """
    agents: dict[str, dict] = {}
    for stats in stats_list:
        for at, u in (stats.get("agents") or {}).items():
            tgt = agents.setdefault(at, {
                "units": 0, "need": 0, "visited": 0, "used": 0,
                "helped": 0, "misled": 0, "neutral": 0,
                "not_used": 0, "not_initiated": 0,
                "buckets": {k: 0 for k in BUCKET_LABELS},
            })
            for k in ("units", "need", "visited", "used", "helped",
                      "misled", "neutral", "not_used", "not_initiated"):
                tgt[k] += int(u.get(k) or 0)
            for k in BUCKET_LABELS:
                tgt["buckets"][k] += int(
                    (u.get("buckets") or {}).get(k) or 0)
    for u in agents.values():
        u["visited_rate"] = _rate(u["visited"], u["need"])
        u["used_rate"] = _rate(u["used"], u["need"])
        if u["need"] == 0:
            u["na_reason"] = "NO_VALID_DENOMINATOR"
    return {
        "agents": agents,
        "overall": _sum_agents(agents),
    }


# ── LLM 叙述 + 指纹缓存 ───────────────────────────────

def _ke_cache_dir() -> str:
    from ...config_loader import get_reports_dir
    return os.path.join(get_reports_dir(), "_knowledge_eval_cache")


def _narrative_fingerprint(stats: dict) -> str:
    """输入指纹：只含程序数字（叙述输入），同数字 → 同缓存。"""
    payload = {at: {k: u.get(k) for k in (
        "units", "need", "visited", "used", "helped", "misled", "neutral",
        "not_used", "not_initiated", "buckets")}
        for at, u in (stats.get("agents") or {}).items()}
    payload["_overall"] = {
        k: (stats.get("overall") or {}).get(k)
        for k in ("need", "visited", "used", "helped", "misled", "neutral")}
    digest = hashlib.md5(
        json.dumps(payload, ensure_ascii=False,
                   sort_keys=True).encode("utf-8")).hexdigest()[:16]
    return f"v{_KE_CACHE_VERSION}_{digest}"


def _cache_path(fingerprint: str) -> str:
    return os.path.join(_ke_cache_dir(), f"{fingerprint}.json.gz")


def _cache_load(fingerprint: str) -> dict | None:
    path = _cache_path(fingerprint)
    if not os.path.isfile(path):
        return None
    try:
        with gzip.open(path, "rt", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _cache_save(fingerprint: str, data: dict) -> None:
    path = _cache_path(fingerprint)
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = f"{path}.{os.getpid()}.tmp"
        with gzip.open(tmp, "wt", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False)
        os.replace(tmp, path)
    except Exception as e:
        log("KNOWLEDGE_EVAL", f"叙述缓存写入失败（不阻断）: {e}")


def _narrative_input(stats: dict) -> str:
    """喂给 LLM 的输入：程序数字 + 桶对比（不含明细原文，防超长）。"""
    lines = []
    o = stats.get("overall") or {}
    lines.append(
        f"整体：需要查 {o.get('need', 0)} 个 case 单元，去查 "
        f"{o.get('visited', 0)}，用上 {o.get('used', 0)}（帮忙 "
        f"{o.get('helped', 0)} + 误导 {o.get('misled', 0)} + 未推动 "
        f"{o.get('neutral', 0)}），查了没用 {o.get('not_used', 0)}，"
        f"没去查 {o.get('not_initiated', 0)}；"
        f"去查率 {o.get('visited_rate')}，用上率 {o.get('used_rate')}")
    for at, u in (stats.get("agents") or {}).items():
        b = u.get("buckets") or {}
        lines.append(
            f"agent {at}：需要查 {u.get('need', 0)} 个 case 单元，去查 "
            f"{u.get('visited', 0)}，用上 {u.get('used', 0)}（帮忙 "
            f"{u.get('helped', 0)} + 误导 {u.get('misled', 0)} + "
            f"未推动 {u.get('neutral', 0)}）；"
            f"掉链子断点条数 A={b.get('A', 0)} C={b.get('C', 0)} "
            f"D={b.get('D', 0)} E={b.get('E', 0)} F={b.get('F', 0)} "
            f"G={b.get('G', 0)}（桶计数为断点条数，可多于 case 数）")
    return "\n".join(lines)


def generate_knowledge_eval_narrative(
    stats: dict, evaluation_id: str = "",
) -> dict:
    """生成 ④任务级结论 + agent 评价行（LLM，指纹缓存）。

    LLM 失败/不可用时返回空叙述字段（数字已在 stats 里，不丢）。
    叙述是「功能可选」段，按平台规则允许规则降级为空。
    """
    if not (stats.get("agents") or {}):
        return {"task_conclusion": "", "agent_lines": {}}

    fingerprint = _narrative_fingerprint(stats)
    cached = _cache_load(fingerprint)
    if cached is not None:
        return cached

    prompt = _NARRATIVE_PROMPT.replace(
        "{data}", _narrative_input(stats))
    messages = [{"role": "user", "content": prompt}]
    try:
        result = llm_mod.chat_json(
            messages, required_keys=["task_conclusion"])
        narrative = {
            "task_conclusion": str(result.get("task_conclusion") or ""),
            "agent_lines": {
                str(k): str(v)
                for k, v in (result.get("agent_lines") or {}).items()
                if str(k) in (stats.get("agents") or {})},
        }
    except Exception as e:
        log("KNOWLEDGE_EVAL",
            f"LLM 叙述生成失败（保留程序数字，叙述为空）: {e}",
            eval_id=evaluation_id)
        return {"task_conclusion": "", "agent_lines": {}}

    _cache_save(fingerprint, narrative)
    return narrative
