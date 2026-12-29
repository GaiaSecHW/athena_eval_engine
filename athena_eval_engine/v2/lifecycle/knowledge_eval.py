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
import threading
from collections import Counter

from ..infra import llm as llm_mod
from ..infra.log_util import log

# ── 常量 ──────────────────────────────────────────────

#: 评价缓存版本（prompt/结构变更时递增，旧缓存自动失效）
#: v2：叙述从"数字复述"改为"改进方向 + 每类别一个真实案例佐证"
_KE_CACHE_VERSION = 2

#: 统计口径版本（v2：去查/用上等分子只在 l1_need=true 的单元内计数，
#: 修复"不需要知识但主动查了"的单元把去查率顶到 >100% 的问题；
#: v3：新增每桶代表案例 + 高频查询（叙述改进方向的原料）；
#: 落库/回填带此版本，版本不符自动重算）
STATS_VERSION = 3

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

下面是各 agent 使用知识库/记忆的真实统计数据、每类掉链子的高频查询与
代表案例（程序统计与真实记录，不可修改）。你的任务是写**改进方向**，
不是复述数字。

输出要求：
- agent_lines 每个 agent 1-3 句：现状一句话（只引用支撑判断的关键
  数字）+ 最优先的 1-2 个改进方向。
- 每个改进方向必须点名责任方和具体动作，从这些里选：
  · 修 agent 知识检索触发（prompt/逻辑）——对应"该查没查"
  · 知识库补充 XX 内容——必须点名缺失主题（用高频查询原文）
  · 清理知识库误导条目——必须点名被误导的查询
  · 修查询生成 / 修 agent 引用习惯 / 核实知识呈现效果
- 方向尽量用一个真实代表案例佐证（case + 查询原文），不得编造。
- 禁止罗列全部桶计数；禁止"总体良好、仍有提升空间"这类套话。
- task_conclusion 2-4 句：跨 agent 按影响面排出最优先的改进方向。
- 只返回 JSON。

输入数据：
{data}

输出 JSON schema：
{
  "task_conclusion": "...",
  "agent_lines": {"<agent_type>": "..."}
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

    # 每桶代表案例 + 高频查询（叙述"改进方向"的原料：让 LLM 能点名
    # 知识库缺什么内容、被什么查询误导，并给一个可核对的案例）。
    # 代表案例 = 该桶最高频查询的一条明细（case + 查询原文 + 返回）。
    for u in agents.values():
        examples: dict[str, dict] = {}
        top_queries: dict[str, list] = {}
        for bk, items in (u.get("details") or {}).items():
            if not items:
                continue
            freq: Counter = Counter(
                str(it.get("query") or "").strip()
                for it in items if str(it.get("query") or "").strip())
            if not freq:
                continue
            best_q, best_n = freq.most_common(1)[0]
            for it in items:
                if str(it.get("query") or "").strip() == best_q:
                    examples[bk] = {
                        "case_id": it.get("case_id"),
                        "query": best_q,
                        "returned": it.get("returned", ""),
                        "session_id": it.get("session_id", ""),
                        "count": best_n,
                    }
                    break
            top_queries[bk] = [
                {"query": q, "count": n} for q, n in freq.most_common(3)]
        u["examples"] = examples
        u["top_queries"] = top_queries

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
                "examples": {}, "top_queries": {},
            })
            for k in ("units", "need", "visited", "used", "helped",
                      "misled", "neutral", "not_used", "not_initiated"):
                tgt[k] += int(u.get(k) or 0)
            for k in BUCKET_LABELS:
                tgt["buckets"][k] += int(
                    (u.get("buckets") or {}).get(k) or 0)
            # 桶代表案例：取计数更高者（跨评测保留最有代表性的一个）
            ex_old = tgt.setdefault("examples", {})
            for bk, ex in (u.get("examples") or {}).items():
                old = ex_old.get(bk)
                if not old or int(ex.get("count") or 0) > \
                        int(old.get("count") or 0):
                    ex_old[bk] = ex
            # 高频查询：同查询原文累加计数后重排 top3
            tq_old = tgt.setdefault("top_queries", {})
            for bk, tops in (u.get("top_queries") or {}).items():
                merged = {t.get("query"): int(t.get("count") or 0)
                          for t in tq_old.get(bk, [])}
                for t in tops:
                    q = t.get("query")
                    merged[q] = merged.get(q, 0) + int(t.get("count") or 0)
                tq_old[bk] = [
                    {"query": q, "count": n}
                    for q, n in sorted(merged.items(),
                                       key=lambda x: -x[1])[:3]]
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
        "not_used", "not_initiated", "buckets", "examples", "top_queries")}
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


#: 叙述输入用的桶标签（掉链子桶 + 帮忙/误导两个"用上"桶）
_NARRATIVE_BUCKET_LABELS = {
    **BUCKET_LABELS,
    "helped": "帮忙（取回且推动结论）",
    "misled": "被误导 → 清知识库脏数据",
}


def _narrative_input(stats: dict) -> str:
    """喂给 LLM 的输入：程序数字 + 责任方分桶 + 高频查询 + 代表案例。"""
    lines = []
    o = stats.get("overall") or {}
    lines.append(
        f"整体：需要查 {o.get('need', 0)} 个 case 单元，去查 "
        f"{o.get('visited', 0)}（去查率 {o.get('visited_rate')}），"
        f"用上 {o.get('used', 0)}（用上率 {o.get('used_rate')}；"
        f"帮忙 {o.get('helped', 0)} / 误导 {o.get('misled', 0)} / "
        f"未推动 {o.get('neutral', 0)}），查了没用 {o.get('not_used', 0)}，"
        f"没去查 {o.get('not_initiated', 0)}")
    for at, u in (stats.get("agents") or {}).items():
        b = u.get("buckets") or {}
        lines.append(
            f"agent {at}：需要查 {u.get('need', 0)}，去查 "
            f"{u.get('visited', 0)}，用上 {u.get('used', 0)}"
            f"（帮忙 {u.get('helped', 0)} / 误导 {u.get('misled', 0)} / "
            f"未推动 {u.get('neutral', 0)}），查了没用 "
            f"{u.get('not_used', 0)}，没去查 {u.get('not_initiated', 0)}")
        parts = [f"{label}（{b.get(code, 0)} 条断点）"
                 for code, label in BUCKET_LABELS.items() if b.get(code, 0)]
        if parts:
            lines.append("  掉链子（含责任方）：" + "；".join(parts))
        for bk, tops in (u.get("top_queries") or {}).items():
            if not tops:
                continue
            label = _NARRATIVE_BUCKET_LABELS.get(bk, bk)
            qs = "、".join(
                f"「{t.get('query')}」{t.get('count')} 次"
                for t in tops[:3])
            lines.append(f"  {label}·高频查询：{qs}")
        for bk, ex in (u.get("examples") or {}).items():
            if not ex:
                continue
            label = _NARRATIVE_BUCKET_LABELS.get(bk, bk)
            ret = str(ex.get("returned") or "").strip()
            lines.append(
                f"  {label}·代表案例：case {ex.get('case_id')} 查询"
                f"「{ex.get('query')}」"
                + (f" 返回「{ret}」" if ret else "（无返回）"))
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


# ── 看板叙述：缓存优先 + 后台预生成 ──────────────────────
_narrative_bg_lock = threading.Lock()
_narrative_bg_running = False


def get_narrative_cached_or_background(stats: dict) -> dict:
    """缓存优先的叙述获取（看板请求路径专用，不同步等 LLM）。

    命中指纹缓存 → 直接返回；未命中 → 启动后台线程生成并落缓存，
    本次返回空叙述（程序数字已在 stats 里，页面先渲染数字）。
    下一次请求命中缓存拿到叙述。

    看板曾因叙述生成在请求路径里同步排队（排在重评测的 ROOT_CAUSE
    压缩调用之后，分钟级阻塞到超时），此函数把 LLM 彻底移出请求路径
    ——数字永远实时，叙述最多滞后一个刷新周期。
    """
    global _narrative_bg_running
    if not (stats.get("agents") or {}):
        return {"task_conclusion": "", "agent_lines": {}}
    fingerprint = _narrative_fingerprint(stats)
    cached = _cache_load(fingerprint)
    if cached is not None:
        return cached
    with _narrative_bg_lock:
        if not _narrative_bg_running:
            _narrative_bg_running = True
            threading.Thread(
                target=_narrative_bg_worker, args=(dict(stats),),
                daemon=True, name="ke-narrative-bg").start()
    return {"task_conclusion": "", "agent_lines": {}}


def _narrative_bg_worker(stats: dict) -> None:
    global _narrative_bg_running
    try:
        generate_knowledge_eval_narrative(stats)
        log("KNOWLEDGE_EVAL", "看板叙述后台预生成完成（下次请求命中缓存）")
    except Exception as e:
        log("KNOWLEDGE_EVAL", f"看板叙述后台生成失败: {e}")
    finally:
        with _narrative_bg_lock:
            _narrative_bg_running = False
