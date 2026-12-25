"""首页看板聚合接口。

GET /api/v2/dashboard/overview — 一次性返回首页看板所需全部指标：

- overall: 跨评测总体误报率/漏报率、回归后误报率/漏报率、TP/FP/FN/TN 合计
- cause_agent_matrix: A-K × agent 交叉表（问题单按 cause_code × agent_type 计数）
- agent_detail: 各 agent 维度明细（问题单数、FP 数、FN 数、误报率、
  回归验证数、回归后误报率）
- dts: 问题单全局统计（by_status / by_cause_code / by_agent_type / total）

数据来源：
- 总体误报率/漏报率：读取所有已完成评测的 {eid}.json 报告
  recall_precision 字段（sum(FP)/sum(TP+FP)、sum(FN)/sum(TP+FN)）
- 回归后误报率/漏报率：dts_issue 表 status 聚合
  （failed/(passed+failed)，按 case_type 区分 FP/FN）
- 交叉表/明细：dts_issue 表 GROUP BY
"""
from __future__ import annotations

import json
import os
from concurrent.futures import ThreadPoolExecutor

from fastapi import APIRouter, HTTPException

from ..infra.log_util import log
from ..infra.db_utils import db_query as _db_query

router = APIRouter(prefix="/api/v2/dashboard", tags=["dashboard"])

# 报告目录（统一从 config_loader 读取）
from ...config_loader import get_reports_dir
REPORTS_DIR = get_reports_dir()

# 报告文件读取并发度（I/O 密集，线程足够）
_IO_WORKERS = 8

# A-K 成因码
_ALL_CAUSE_CODES = list("ABCDEFGHIJK")

# 6 个 agent 类型（集中配置见 v2/core/agents.py）
from ..core.agents import ALL_AGENT_TYPES as _ALL_AGENT_TYPES


def _eval_status_counts() -> dict:
    """评测总数与各状态计数（首页 KPI 用，避免前端拉全量评测列表）。"""
    def _query(cur):
        cur.execute("SELECT evaluation_status, COUNT(*) FROM evaluation "
                    "GROUP BY evaluation_status")
        by_status = {row[0]: int(row[1]) for row in cur.fetchall()}
        return {"total": sum(by_status.values()), "by_status": by_status}
    return _db_query(_query)


def _completed_eids() -> list[str]:
    """已完成评测 ID 列表（三个聚合函数共用一次查询）。"""
    def _query(cur):
        cur.execute(
            "SELECT evaluation_id FROM evaluation "
            "WHERE evaluation_status IN ('COMPLETED','COMPLETED_WITH_WARNINGS')"
        )
        return [row[0] for row in cur.fetchall()]
    return _db_query(_query)


def _parallel_map(fn, items):
    """并发执行 fn(item)，按输入顺序返回结果。"""
    items = list(items)
    if not items:
        return []
    if len(items) == 1:
        return [fn(items[0])]
    with ThreadPoolExecutor(max_workers=min(_IO_WORKERS, len(items))) as pool:
        return list(pool.map(fn, items))


def _eval_mode_of(eid: str) -> str:
    """读取评测的 eval_mode（runtime/dev）。

    从 {eid}_debug_ingesting.json 的 eval_mode 字段读取；
    文件缺失时返回 ""（无法归类）。
    """
    path = os.path.join(REPORTS_DIR, f"{eid}_debug_ingesting.json")
    if not os.path.isfile(path):
        return ""
    try:
        with open(path, "r", encoding="utf-8") as f:
            d = json.loads(f.read())
        mode = d.get("eval_mode", "")
        return mode if mode in ("runtime", "dev") else ""
    except Exception:
        return ""


# evaluation_summary 列（顺序与 _normalize_summary 对应）
_SUMMARY_COLS = (
    "evaluation_id", "eval_mode", "tp_count", "fp_count", "fn_count", "tn_count",
    "recall_rate", "precision_rate", "fpr_rate",
    "agent_outcomes", "breakpoint_distribution",
    "project_id", "task_id", "annotation_stats", "knowledge_eval",
)


def _json_obj(v) -> dict:
    """JSON 列可能是 str 或已解析的 dict。"""
    if not v:
        return {}
    if isinstance(v, dict):
        return v
    try:
        return json.loads(v) or {}
    except (json.JSONDecodeError, TypeError):
        return {}


def _normalize_summary(row: dict) -> dict:
    """把 evaluation_summary 行归一成聚合用的结构。"""
    return {
        "eval_mode": row.get("eval_mode") or "unknown",
        "tp": int(row.get("tp_count") or 0),
        "fp": int(row.get("fp_count") or 0),
        "fn": int(row.get("fn_count") or 0),
        "tn": int(row.get("tn_count") or 0),
        "agent_outcomes": _json_obj(row.get("agent_outcomes")),
        "breakpoint_distribution": _json_obj(row.get("breakpoint_distribution")),
        "project_id": row.get("project_id") or "",
        "task_id": row.get("task_id") or "",
        "source": str(row.get("source") or "platform").strip().lower(),
        "annotation_stats": _json_obj(row.get("annotation_stats")),
        "knowledge_eval": _json_obj(row.get("knowledge_eval")),
    }


def _load_summaries(eids: list[str]) -> dict[str, dict]:
    """从 evaluation_summary 读汇总；旧评测缺行时从报告文件回填（一次性）。"""
    if not eids:
        return {}
    cols = ", ".join(f"es.{c}" for c in _SUMMARY_COLS)

    def _query(cur):
        ph = ",".join(["%s"] * len(eids))
        cur.execute(
            f"SELECT {cols}, "
            "JSON_UNQUOTE(JSON_EXTRACT(snap.config_json,'$.manifest.source')) "
            "FROM evaluation_summary es "
            "LEFT JOIN evaluation_snapshot snap "
            "  ON snap.evaluation_id = es.evaluation_id "
            f"WHERE es.evaluation_id IN ({ph})",
            tuple(eids),
        )
        rows = []
        for r in cur.fetchall():
            d = dict(zip(_SUMMARY_COLS, r[:-1]))
            d["source"] = r[-1] or "platform"
            rows.append(d)
        return rows

    try:
        rows = _db_query(_query)
    except Exception as e:
        # 表未迁移/DB 异常：退回读文件，保证看板可用
        log("DASHBOARD", f"读取 evaluation_summary 失败，回退文件读取: {e}")
        return _backfill_summaries(eids, persist=False)
    out = {r["evaluation_id"]: _normalize_summary(r) for r in rows}
    missing = [eid for eid in eids if eid not in out]
    if missing:
        out.update(_backfill_summaries(missing))
    # 存量评测补 annotation_stats（每个进程只尝试一次；只更新该列，
    # 不覆盖已有的计数指标）
    global _annotation_backfill_attempted
    need_stats = [eid for eid in eids
                  if eid in out and not (out[eid].get("annotation_stats") or {})]
    if need_stats and not _annotation_backfill_attempted:
        _annotation_backfill_attempted = True
        try:
            _backfill_annotation_stats(need_stats, out)
        except Exception as e:
            log("DASHBOARD", f"回填 annotation_stats 失败: {e}")
    # 存量评测补 knowledge_eval（每个进程只尝试一次；只更新该列）。
    # 口径版本不符（stats_version 落后）的也重算，保证统计口径升级后
    # 存量数据自动刷新。
    global _knowledge_eval_backfill_attempted
    from ..lifecycle.knowledge_eval import STATS_VERSION as _KE_STATS_VERSION

    def _ke_stale(s: dict) -> bool:
        ke = s.get("knowledge_eval") or {}
        return not ke or ke.get("stats_version") != _KE_STATS_VERSION

    need_ke = [eid for eid in eids if eid in out and _ke_stale(out[eid])]
    if need_ke and not _knowledge_eval_backfill_attempted:
        _knowledge_eval_backfill_attempted = True
        try:
            _backfill_knowledge_eval(need_ke, out)
        except Exception as e:
            log("DASHBOARD", f"回填 knowledge_eval 失败: {e}")
    return out


_annotation_backfill_attempted = False


def _backfill_annotation_stats(eids: list[str], out: dict[str, dict]) -> None:
    """从 INGESTING 调试文件回填存量评测的人工确认标注完整度。"""
    from ..lifecycle.root_cause_analyzer import build_annotation_stats

    def _read_one(eid: str):
        path = os.path.join(REPORTS_DIR, f"{eid}_debug_ingesting.json")
        if not os.path.isfile(path):
            return None
        try:
            with open(path, "r", encoding="utf-8") as f:
                ing = json.load(f) or {}
            project_id = task_id = ""
            for e in (ing.get("entries") or []):
                if not project_id and e.get("project_id"):
                    project_id = str(e.get("project_id"))
                if not task_id and e.get("task_id"):
                    task_id = str(e.get("task_id"))
                if project_id and task_id:
                    break
            cases = ((ing.get("baseline") or {}).get("cases") or [])
            cd = {str(c.get("case_id")): c
                  for c in cases if c.get("case_id")}
            stats = build_annotation_stats(cd) if cd else {}
            return eid, project_id, task_id, stats
        except Exception as e:
            log("DASHBOARD", f"读取 INGESTING 调试文件失败 {eid}: {e}")
            return None

    rows = []
    for item in _parallel_map(_read_one, eids):
        if not item:
            continue
        eid, project_id, task_id, stats = item
        if not stats:
            continue
        out[eid]["annotation_stats"] = stats
        out[eid]["project_id"] = project_id
        out[eid]["task_id"] = task_id
        rows.append((project_id, task_id,
                     json.dumps(stats, ensure_ascii=False), eid))
    if not rows:
        return

    def _write(cur):
        cur.executemany(
            "UPDATE evaluation_summary "
            "SET project_id=%s, task_id=%s, annotation_stats=%s "
            "WHERE evaluation_id=%s",
            rows,
        )
    _db_query(_write)
    log("DASHBOARD", f"回填 annotation_stats {len(rows)} 个评测")


_knowledge_eval_backfill_attempted = False


def _backfill_knowledge_eval(eids: list[str], out: dict[str, dict]) -> None:
    """从 ROOT_CAUSE 调试文件回填存量评测的知识记忆评价。

    存量评测的 FINALIZE 早于本功能上线，evaluation_summary 没有
    knowledge_eval 列值；RCA 结果在 _debug_root_cause.json 里，
    重建统计后回写（纯程序统计，秒级；逐评测 ④ 叙述由
    /report/lifecycle 打开时懒生成，不在请求路径串行跑 LLM）。

    同时补写任务报告文件：{eid}_lifecycle.json 缺 knowledge_eval 字段时
    追加写入（全量含②③明细）——数据源是同次评测的 RCA 产物，原有冻结
    字段不动，只补当时数据算出的新段；已有该字段（新评测/已补写）跳过。
    """
    from ..lifecycle.knowledge_eval import (
        STATS_VERSION,
        build_knowledge_eval_stats,
    )

    def _read_one(eid: str):
        path = os.path.join(REPORTS_DIR, f"{eid}_debug_root_cause.json")
        if not os.path.isfile(path):
            return None
        try:
            with open(path, "r", encoding="utf-8") as f:
                rc = (json.load(f) or {}).get("results") or []
            if not isinstance(rc, list) or not rc:
                return None
            stats = build_knowledge_eval_stats(rc)
            stats["stats_version"] = STATS_VERSION
            # 逐评测 ④ 叙述不在此生成（避免在请求路径里串行跑 N 次
            # LLM，192 个评测要小时级）：任务报告打开时由
            # /report/lifecycle 懒生成并补写文件（指纹缓存）。
            stats["narrative"] = {"task_conclusion": "", "agent_lines": {}}
            return eid, stats
        except Exception as e:
            log("DASHBOARD", f"读取 ROOT_CAUSE 调试文件失败 {eid}: {e}")
            return None

    def _patch_lifecycle_file(eid: str, stats: dict) -> None:
        """历史 lifecycle 报告补写 knowledge_eval 段（幂等；口径版本
        落后时重写该段，其余冻结字段不动）。"""
        path = os.path.join(REPORTS_DIR, f"{eid}_lifecycle.json")
        if not os.path.isfile(path):
            return
        try:
            with open(path, "r", encoding="utf-8") as f:
                report = json.load(f)
            if not isinstance(report, dict):
                return
            existing = report.get("knowledge_eval")
            if existing is not None and \
                    isinstance(existing, dict) and \
                    existing.get("stats_version") == stats.get("stats_version"):
                return
            report["knowledge_eval"] = stats
            tmp = f"{path}.{os.getpid()}.tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(report, f, ensure_ascii=False, indent=2)
            os.replace(tmp, path)
        except Exception as e:
            log("DASHBOARD", f"补写 lifecycle 报告失败 {eid}（不阻断）: {e}")

    rows = []
    for item in _parallel_map(_read_one, eids):
        if not item:
            continue
        eid, stats = item
        # 落库版不含明细（与 orchestrator._ke_summary 同规则）
        agents = {
            at: {k: v for k, v in u.items() if k != "details"}
            for at, u in (stats.get("agents") or {}).items()}
        summary = {
            "stats_version": STATS_VERSION,
            "coverage": stats.get("coverage") or {},
            "agents": agents,
            "overall": stats.get("overall") or {},
            "narrative": stats.get("narrative") or {},
        }
        out[eid]["knowledge_eval"] = summary
        rows.append((json.dumps(summary, ensure_ascii=False), eid))
        # 任务报告文件补写（全量含明细）
        _patch_lifecycle_file(eid, stats)
    # 覆盖率日志：无法重建的评测显式列出（安静缺失 → 可见缺失）
    backfilled = {r[1] for r in rows}
    no_source = [eid for eid in eids if eid not in backfilled]
    if no_source:
        log("DASHBOARD",
            f"knowledge_eval 回填覆盖 {len(backfilled)}/{len(eids)}；"
            f"无法重建 {len(no_source)} 个（无 _debug_root_cause.json 或"
            f"无可分析结果，不进看板聚合）: "
            f"{', '.join(no_source[:10])}"
            f"{'…' if len(no_source) > 10 else ''}")

    if not rows:
        return

    def _write(cur):
        cur.executemany(
            "UPDATE evaluation_summary "
            "SET knowledge_eval=%s "
            "WHERE evaluation_id=%s",
            rows,
        )
    _db_query(_write)
    log("DASHBOARD", f"回填 knowledge_eval {len(rows)} 个评测")


def _aggregate_knowledge_eval(summaries: dict[str, dict]) -> dict:
    """知识记忆使用评价（首页 agent 级聚合，领导视角）。

    口径：每个 (project, task) 取最新评测的冻结结果（与人工确认分析
    同一去重规则），跨任务按 agent 合并数字——无时间窗口。
    叙述由 LLM 基于聚合数字生成、输入指纹缓存（同数字同输出）。
    """
    from ..lifecycle.knowledge_eval import (
        merge_knowledge_eval_stats,
        generate_knowledge_eval_narrative,
    )
    latest: dict[tuple[str, str], dict] = {}
    for eid, s in summaries.items():
        ke = s.get("knowledge_eval") or {}
        if not (ke.get("agents") or {}):
            continue
        pid = str(s.get("project_id") or "")
        tid = str(s.get("task_id") or "")
        key = (pid, tid) if (pid or tid) else ("", str(eid))
        prev = latest.get(key)
        if prev is None or str(eid) > str(prev.get("_eid") or ""):
            latest[key] = {**ke, "_eid": eid}
    if not latest:
        return {}

    merged = merge_knowledge_eval_stats(list(latest.values()))
    try:
        merged["narrative"] = generate_knowledge_eval_narrative(merged)
    except Exception as e:
        log("DASHBOARD", f"知识记忆评价叙述生成失败（保留数字）: {e}")
        merged["narrative"] = {"task_conclusion": "", "agent_lines": {}}
    merged["task_count"] = len(latest)
    return merged


def _backfill_summaries(eids: list[str], persist: bool = True) -> dict[str, dict]:
    """旧评测（FINALIZE 之前完成）没有索引行：读一次报告文件并回写。"""
    def _read_one(eid: str):
        mode = _eval_mode_of(eid) or "unknown"
        project_id = task_id = ""
        annotation_stats: dict = {}

        rp: dict = {}
        base_path = os.path.join(REPORTS_DIR, f"{eid}.json")
        if os.path.isfile(base_path):
            try:
                with open(base_path, "r", encoding="utf-8") as f:
                    rp = (json.load(f) or {}).get("recall_precision") or {}
            except Exception:
                rp = {}

        agent_outcomes: dict = {}
        cm_path = os.path.join(REPORTS_DIR, f"{eid}_debug_case_matching.json")
        if os.path.isfile(cm_path):
            try:
                with open(cm_path, "r", encoding="utf-8") as f:
                    cm = json.load(f) or {}
                agent_outcomes = cm.get("agent_outcomes") or {}
                if not agent_outcomes:
                    # 旧 dump 无 agent_outcomes：从 matches + parsing 反推
                    agent_outcomes = _agent_outcomes_from_matches(eid, cm)
            except Exception as e:
                log("DASHBOARD", f"回填 case_matching 失败 {eid}: {e}")

        bp: dict = {}
        lp = os.path.join(REPORTS_DIR, f"{eid}_lifecycle.json")
        if os.path.isfile(lp):
            try:
                with open(lp, "r", encoding="utf-8") as f:
                    bp = (json.load(f) or {}).get("breakpoint_distribution") or {}
            except Exception:
                bp = {}

        # 人工确认标注完整度 + 项目/任务：从 INGESTING 调试文件回填
        ing_path = os.path.join(REPORTS_DIR, f"{eid}_debug_ingesting.json")
        if os.path.isfile(ing_path):
            try:
                with open(ing_path, "r", encoding="utf-8") as f:
                    ing = json.load(f) or {}
                for e in (ing.get("entries") or []):
                    if not project_id and e.get("project_id"):
                        project_id = str(e.get("project_id"))
                    if not task_id and e.get("task_id"):
                        task_id = str(e.get("task_id"))
                    if project_id and task_id:
                        break
                cases = ((ing.get("baseline") or {}).get("cases") or [])
                cd = {str(c.get("case_id")): c
                      for c in cases if c.get("case_id")}
                if cd:
                    from ..lifecycle.root_cause_analyzer import (
                        build_annotation_stats)
                    annotation_stats = build_annotation_stats(cd)
            except Exception as e:
                log("DASHBOARD", f"回填人工确认标注统计失败 {eid}: {e}")

        return (eid, mode, rp, agent_outcomes, bp,
                project_id, task_id, annotation_stats)

    out: dict[str, dict] = {}
    upserts: list[tuple] = []
    for item in _parallel_map(_read_one, eids):
        if not item:
            continue
        (eid, mode, rp, agent_outcomes, bp,
         project_id, task_id, annotation_stats) = item
        out[eid] = {
            "eval_mode": mode,
            "tp": int(rp.get("tp_count") or 0),
            "fp": int(rp.get("fp_count") or 0),
            "fn": int(rp.get("fn_count") or 0),
            "tn": int(rp.get("tn_count") or 0),
            "agent_outcomes": agent_outcomes,
            "breakpoint_distribution": bp,
            "project_id": project_id,
            "task_id": task_id,
            "annotation_stats": annotation_stats,
        }
        upserts.append((
            eid, mode,
            out[eid]["tp"], out[eid]["fp"], out[eid]["fn"], out[eid]["tn"],
            rp.get("recall_rate"), rp.get("precision_rate"), rp.get("fpr_rate"),
            json.dumps(agent_outcomes, ensure_ascii=False),
            json.dumps(bp, ensure_ascii=False),
            project_id, task_id,
            json.dumps(annotation_stats, ensure_ascii=False),
        ))

    if upserts and persist:
        def _write(cur):
            cur.executemany(
                "INSERT INTO evaluation_summary "
                "(evaluation_id, eval_mode, tp_count, fp_count, fn_count, tn_count, "
                " recall_rate, precision_rate, fpr_rate, agent_outcomes, "
                " breakpoint_distribution, project_id, task_id, annotation_stats) "
                "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) "
                "ON DUPLICATE KEY UPDATE "
                "eval_mode=VALUES(eval_mode), tp_count=VALUES(tp_count), "
                "fp_count=VALUES(fp_count), fn_count=VALUES(fn_count), "
                "tn_count=VALUES(tn_count), recall_rate=VALUES(recall_rate), "
                "precision_rate=VALUES(precision_rate), fpr_rate=VALUES(fpr_rate), "
                "agent_outcomes=VALUES(agent_outcomes), "
                "breakpoint_distribution=VALUES(breakpoint_distribution), "
                "project_id=VALUES(project_id), task_id=VALUES(task_id), "
                "annotation_stats=VALUES(annotation_stats)",
                upserts,
            )
        try:
            _db_query(_write)
        except Exception as e:
            log("DASHBOARD", f"回填 evaluation_summary 失败: {e}")

    return out


def _agent_outcomes_from_matches(eid: str, cm: dict) -> dict:
    """旧 dump 无 agent_outcomes：从 matches + parsing 反推各 agent TP/FP。"""
    sid_to_agent: dict[str, str] = {}
    ps_path = os.path.join(REPORTS_DIR, f"{eid}_debug_parsing.json")
    if os.path.isfile(ps_path):
        try:
            with open(ps_path, "r", encoding="utf-8") as f:
                ps = json.load(f) or {}
            for pack in ps.get("data_packs", []):
                at = pack.get("agent_type", "")
                for s in (pack.get("sessions", []) or []):
                    sid = s.get("session_id", "")
                    if sid and at:
                        sid_to_agent[sid] = at
        except Exception as e:
            log("DASHBOARD", f"读取 parsing 失败 {eid}: {e}")

    stats: dict[str, dict] = {}
    for m in (cm.get("matches", []) or []):
        outcome = m.get("outcome", "")
        if outcome not in ("TP", "FP"):
            continue
        key = "tp" if outcome == "TP" else "fp"
        mining = m.get("mining_sessions", []) or []
        bumped = set()
        for sid in mining:
            agent = sid_to_agent.get(sid, "")
            if agent and agent not in bumped:
                bumped.add(agent)
                a = stats.setdefault(agent, {"tp": 0, "fp": 0, "fn": 0})
                a[key] = a.get(key, 0) + 1
    return stats


# 断点矩阵的 L 级别（L1 是前置判定，不是断点）
_BP_LEVELS = ["L2", "L3", "L4", "L5", "L6", "L7", "L8"]


def _aggregate_breakpoints(summaries: dict[str, dict]) -> dict:
    """汇总断点分布（agent × L2-L8），按 eval_mode 分组。

    数据来自 evaluation_summary.breakpoint_distribution，不读 lifecycle 文件。
    """
    def _empty() -> dict:
        return {a: {lv: 0 for lv in _BP_LEVELS} for a in _ALL_AGENT_TYPES}

    grouped: dict[str, dict] = {
        "runtime": _empty(), "dev": _empty(), "unknown": _empty(),
    }

    for s in summaries.values():
        mode = s.get("eval_mode") or "unknown"
        dist = s.get("breakpoint_distribution") or {}
        bucket = grouped.setdefault(mode, _empty())
        for agent, levels in dist.items():
            if not isinstance(levels, dict):
                continue
            if agent not in bucket:
                bucket[agent] = {lv: 0 for lv in _BP_LEVELS}
            for lv in _BP_LEVELS:
                bucket[agent][lv] += int(levels.get(lv) or 0)
    return grouped


def _aggregate_reports(summaries: dict[str, dict]) -> dict:
    """按 eval_mode 汇总 recall_precision（来自 evaluation_summary）。

    Returns:
        {
            "runtime": {"tp": N, "fp": N, "fn": N, "tn": N, "count": N},
            "dev": {...},
            "unknown": {...},
        }
    """
    grouped: dict[str, dict] = {
        "runtime": {"tp": 0, "fp": 0, "fn": 0, "tn": 0, "count": 0},
        "dev": {"tp": 0, "fp": 0, "fn": 0, "tn": 0, "count": 0},
        "unknown": {"tp": 0, "fp": 0, "fn": 0, "tn": 0, "count": 0},
    }

    for s in summaries.values():
        mode = s.get("eval_mode") or "unknown"
        bucket = grouped.setdefault(mode, {"tp": 0, "fp": 0, "fn": 0, "tn": 0, "count": 0})
        bucket["tp"] += s.get("tp", 0)
        bucket["fp"] += s.get("fp", 0)
        # 运行态没有漏报基线：历史报告里即使有 FN 也不计入运行态统计
        bucket["fn"] += (0 if mode == "runtime" else s.get("fn", 0))
        bucket["tn"] += s.get("tn", 0)
        bucket["count"] += 1
    return grouped


# Agent 归并映射：同一产品线的多个 agent 合并统计
# （Turing 家族 = turing + ai4web_* + ai4apk + ai4red + ai4app_*；
#   Argo 家族 = argo + argo-flash；Dataflow 含 KG-Source 扫描；
#   SecMate 含 SecMate Scan）
_AGENT_GROUP_MAP = {
    "ai4web_deep": "turing",
    "ai4web_fast": "turing",
    "ai4web_third": "turing",
    "ai4apk": "turing",
    "aiforapkprivacyaudit": "turing",
    "ai4red": "turing",
    "ai4app_deep": "turing",
    "ai4app_fast": "turing",
    "argo-flash": "argo",
    "kg_source_vuln_scan_e2e": "dataflow",
    "secmate_scan": "secmate",
}


def _platform_stats_by_agent() -> dict[str, dict]:
    """平台各 agent 的人工确认统计（平台口径，不分评测模式）。

    恒等式：人工确认问题数 = 确认漏洞 + 确认非误报 + 确认误报
    （未确认的上报不计入）。
    数据源：project_task_summary（平台源，与报表页/平台任务详情同一
    口径）；HIS 源不合入，保证两页数字一致。
    """
    def _do(cur):
        out: dict[str, dict] = {}

        def _add(at, cv, cnf, cfp):
            at = _AGENT_GROUP_MAP.get(str(at), str(at))
            a = out.setdefault(str(at), {
                "confirmed_vulnerable": 0,
                "confirmed_not_vulnerable": 0, "confirmed_fp": 0})
            a["confirmed_vulnerable"] += int(cv or 0)
            a["confirmed_not_vulnerable"] += int(cnf or 0)
            a["confirmed_fp"] += int(cfp or 0)

        cur.execute(
            "SELECT agent_type, SUM(confirmed_vulnerable), "
            "SUM(confirmed_not_vulnerable), SUM(confirmed_fp) "
            "FROM project_task_summary "
            "WHERE agent_type IS NOT NULL AND agent_type != '' "
            "GROUP BY agent_type")
        for row in cur.fetchall():
            _add(*row)
        for a in out.values():
            a["confirmed_total"] = (a["confirmed_vulnerable"]
                                     + a["confirmed_not_vulnerable"]
                                     + a["confirmed_fp"])
        return out

    try:
        return _db_query(_do) or {}
    except Exception as e:
        log("DASHBOARD", f"平台 agent 统计查询失败: {e}")
        return {}


def _aggregate_annotation_for(summaries: dict[str, dict]) -> dict:
    """人工确认标注完整度（单一来源）。

    同一任务可能被多次评测，按 (project_id, task_id) 去重、取最新评测，
    避免重复计数。只有填写了具体原因（下拉之外的扩展信息）的误报，
    才进入根因分析；这里展示整体标注质量和缺失率。
    """
    latest: dict[tuple[str, str], dict] = {}
    for eid, s in summaries.items():
        stats = s.get("annotation_stats") or {}
        if not stats:
            continue
        pid = str(s.get("project_id") or "")
        tid = str(s.get("task_id") or "")
        key = (pid, tid) if (pid or tid) else ("", str(eid))
        prev = latest.get(key)
        if prev is None or str(eid) > str(prev.get("_eid") or ""):
            latest[key] = {**stats, "_eid": eid}

    total = with_extension = dropdown_only = 0
    by_reason: dict[str, dict] = {}
    for stats in latest.values():
        total += int(stats.get("total") or 0)
        with_extension += int(stats.get("with_extension") or 0)
        dropdown_only += int(stats.get("dropdown_only") or 0)
        for reason, bucket in (stats.get("by_reason") or {}).items():
            if not isinstance(bucket, dict):
                continue
            agg = by_reason.setdefault(
                reason, {"total": 0, "with_extension": 0, "dropdown_only": 0})
            b_total = int(bucket.get("total") or 0)
            b_ext = int(bucket.get("with_extension") or 0)
            agg["total"] += b_total
            agg["with_extension"] += b_ext
            agg["dropdown_only"] += max(0, b_total - b_ext)

    return {
        "total": total,
        "with_extension": with_extension,
        "dropdown_only": dropdown_only,
        "missing_rate": (round(dropdown_only / total, 4) if total else None),
        "task_count": len(latest),
        "by_reason": by_reason,
    }


def _aggregate_annotation_analysis(summaries: dict[str, dict]) -> dict:
    """人工确认标注完整度（首页「人工确认分析」），平台与 HIS 分开统计。"""
    overall = _aggregate_annotation_for(summaries)
    overall["sources"] = {
        "platform": _aggregate_annotation_for({
            eid: s for eid, s in summaries.items()
            if (s.get("source") or "platform") != "his"}),
        "his": _aggregate_annotation_for({
            eid: s for eid, s in summaries.items()
            if (s.get("source") or "platform") == "his"}),
    }
    return overall


def _query_dts_aggregate() -> dict:
    """从 dts_issue 表聚合：交叉矩阵、agent 明细、回归统计、全局统计。

    Returns:
        {
            "cause_agent_matrix": {"A": {"turing": N, ...}, ...},
            "agent_detail": [
                {"agent": str, "issues": N, "passed": N,
                 "no_regression": N, "unattributable": N, "pending": N},
            ],
            "agent_detail_by_mode": {"runtime": [...], "dev": [...],
                                     "unknown": [...]},
            "post_stats": {"passed": N, "failed": N},   # 全局回归验证数
            "post_stats_by_mode": {"runtime": {"FP": {...}, "FN": {...}}, ...},
            "dts": {"by_status": {}, "by_cause_code": {}, "by_agent_type": {},
                    "by_case_type": {}, "total": N},
        }
    """
    def _do_query(cur):
        # 1. A-K × agent 交叉矩阵（agent_type 逗号分隔多值，拆开计数）
        cur.execute(
            "SELECT cause_code, agent_type, COUNT(*) FROM dts_issue "
            "WHERE cause_code IS NOT NULL AND cause_code != '' "
            "AND agent_type IS NOT NULL AND agent_type != '' "
            "GROUP BY cause_code, agent_type"
        )
        matrix: dict[str, dict[str, int]] = {c: {} for c in _ALL_CAUSE_CODES}
        for cause, agents, cnt in cur.fetchall():
            for at in str(agents).split(","):
                at = at.strip()
                if not at:
                    continue
                matrix.setdefault(cause, {})[at] = matrix.get(cause, {}).get(at, 0) + cnt

        # 2. agent 维度明细：eval_mode × agent_type × case_type × status
        #    DTS 问题单没有 eval_mode 列，关联 evaluation_summary 取评测模式；
        #    旧评测缺 summary 时归入 unknown。
        cur.execute(
            "SELECT COALESCE(es.eval_mode, 'unknown') AS m, "
            "       d.agent_type, d.case_type, d.status, COUNT(*) "
            "FROM dts_issue d "
            "LEFT JOIN evaluation_summary es "
            "  ON es.evaluation_id = d.evaluation_id "
            "GROUP BY m, d.agent_type, d.case_type, d.status"
        )
        agent_agg: dict[str, dict] = {}
        agent_agg_by_mode: dict[str, dict] = {
            "runtime": {}, "dev": {}, "unknown": {}}

        # 问题修复率口径（与周期报告 _fix_rate_snapshot 一致）：
        # 已关闭(修复)=passed/no_regression/unattributable；
        # 待修复=open/failed；invalid/not_issue 不占问题数量（不入分母）。
        def _add_agent(bucket_map: dict, at: str, status: str,
                       cnt: int) -> None:
            if status not in ("passed", "no_regression", "unattributable",
                              "open", "failed"):
                return
            a = bucket_map.setdefault(
                at, {"issues": 0, "passed": 0, "no_regression": 0,
                     "unattributable": 0, "pending": 0})
            a["issues"] += cnt
            if status == "passed":
                a["passed"] += cnt
            elif status == "no_regression":
                a["no_regression"] += cnt
            elif status == "unattributable":
                a["unattributable"] += cnt
            else:
                a["pending"] += cnt

        for mode, agents, case_type, status, cnt in cur.fetchall():
            if not agents:
                continue
            mode = mode if mode in agent_agg_by_mode else "unknown"
            for at in str(agents).split(","):
                at = at.strip()
                if not at:
                    continue
                at = _AGENT_GROUP_MAP.get(at, at)
                _add_agent(agent_agg, at, status, cnt)
                _add_agent(agent_agg_by_mode[mode], at, status, cnt)

        # 3. 回归验证统计：全局 + 按 eval_mode
        cur.execute(
            "SELECT COALESCE(es.eval_mode, 'unknown') AS m, "
            "       d.case_type, d.status, COUNT(*) "
            "FROM dts_issue d "
            "LEFT JOIN evaluation_summary es "
            "  ON es.evaluation_id = d.evaluation_id "
            "GROUP BY m, d.case_type, d.status"
        )
        post: dict = {"FP": {"passed": 0, "failed": 0},
                      "FN": {"passed": 0, "failed": 0}}
        post_by_mode: dict[str, dict] = {
            mode: {"FP": {"passed": 0, "failed": 0},
                   "FN": {"passed": 0, "failed": 0}}
            for mode in ("runtime", "dev", "unknown")}
        for mode, case_type, status, cnt in cur.fetchall():
            mode = mode if mode in post_by_mode else "unknown"
            for bucket in (post, post_by_mode[mode]):
                b = bucket.setdefault(
                    case_type or "FP", {"passed": 0, "failed": 0})
                if status == "passed":
                    b["passed"] += cnt
                elif status == "failed":
                    b["failed"] += cnt

        # 3b. 误报/漏报“已消减”数：回归关单（passed，误报已消除）与
        #     无回归关单（no_regression，未回归即关闭）都算修复消减，
        #     按 case 去重（同一 case 跨评测只算一次）。
        cur.execute(
            "SELECT COALESCE(es.eval_mode, 'unknown') AS m, d.case_type, "
            "       COUNT(DISTINCT d.case_id) "
            "FROM dts_issue d "
            "LEFT JOIN evaluation_summary es "
            "  ON es.evaluation_id = d.evaluation_id "
            "WHERE d.status IN ('passed', 'no_regression') "
            "GROUP BY m, d.case_type"
        )
        eliminated: dict = {}
        eliminated_by_mode: dict[str, dict] = {
            mode: {} for mode in ("runtime", "dev", "unknown")}
        for mode, case_type, cnt in cur.fetchall():
            mode = mode if mode in eliminated_by_mode else "unknown"
            key = case_type or "FP"
            eliminated[key] = eliminated.get(key, 0) + int(cnt)
            eliminated_by_mode[mode][key] = \
                eliminated_by_mode[mode].get(key, 0) + int(cnt)

        # 4. 全局统计（复用 get_dts_stats 口径）
        cur.execute("SELECT status, COUNT(*) FROM dts_issue GROUP BY status")
        by_status = {r[0]: r[1] for r in cur.fetchall()}
        cur.execute("SELECT cause_code, COUNT(*) FROM dts_issue GROUP BY cause_code")
        by_cause = {r[0]: r[1] for r in cur.fetchall()}
        cur.execute("SELECT agent_type, COUNT(*) FROM dts_issue GROUP BY agent_type")
        by_agent = {r[0]: r[1] for r in cur.fetchall()}
        cur.execute("SELECT case_type, COUNT(*) FROM dts_issue GROUP BY case_type")
        by_case_type = {r[0]: r[1] for r in cur.fetchall()}
        cur.execute("SELECT COUNT(*) FROM dts_issue")
        total = cur.fetchone()[0]

        agent_detail = sorted(
            ({"agent": at, **agg} for at, agg in agent_agg.items()),
            key=lambda x: -x["issues"],
        )
        agent_detail_by_mode = {
            mode: sorted(
                ({"agent": at, **agg} for at, agg in bucket.items()),
                key=lambda x: -x["issues"],
            )
            for mode, bucket in agent_agg_by_mode.items()
        }
        return {
            "cause_agent_matrix": matrix,
            "agent_detail": agent_detail,
            "agent_detail_by_mode": agent_detail_by_mode,
            "post_stats": post,
            "post_stats_by_mode": post_by_mode,
            "eliminated": eliminated,
            "eliminated_by_mode": eliminated_by_mode,
            "dts": {
                "by_status": by_status,
                "by_cause_code": by_cause,
                "by_agent_type": by_agent,
                "by_case_type": by_case_type,
                "total": total,
            },
        }

    try:
        return _db_query(_do_query)
    except Exception as e:
        log("DASHBOARD", f"DTS 聚合查询失败: {e}")
        raise HTTPException(status_code=500, detail=f"DTS 聚合查询失败: {e}")


@router.get("/overview")
def get_dashboard_overview():
    """首页看板聚合指标。

    Returns:
        {
            "overall": {
                "total_fpr": float | None,   # 总体误报率 sum(FP)/sum(TP+FP)
                "total_fnr": float | None,   # 总体漏报率 sum(FN)/sum(TP+FN)
                "post_fpr": float | None,    # 回归后误报率 failed/(passed+failed) 全局
                "post_fnr": float | None,    # 回归后漏报率（FN 问题单回归验证）
                "tp": int, "fp": int, "fn": int, "tn": int,
                "report_count": int,          # 参与聚合的评测数
            },
            "cause_agent_matrix": {...},
            "agent_detail": [...],
            "dts": {...},
            "updated_at": str,
        }
    """
    from datetime import datetime, timezone, timedelta

    # 已完成评测列表 + 汇总索引：一次查询拿到全部聚合输入，不读大报告文件
    try:
        eids = _completed_eids()
    except Exception as e:
        log("DASHBOARD", f"查询已完成评测失败: {e}")
        raise HTTPException(status_code=500, detail=f"查询已完成评测失败: {e}")
    summaries = _load_summaries(eids)

    # 1. 跨评测 fpr/fnr（按 eval_mode 分组：runtime/dev/unknown）
    reports = _aggregate_reports(summaries)
    overall_by_mode: dict[str, dict] = {}
    for mode in ("runtime", "dev", "unknown"):
        b = reports.get(mode, {}) or {}
        btp, bfp, bfn, btn = b.get("tp", 0), b.get("fp", 0), b.get("fn", 0), b.get("tn", 0)
        b_fpr = (bfp / (btp + bfp)) if (btp + bfp) > 0 else None
        b_fnr = (bfn / (btp + bfn)) if (btp + bfn) > 0 else None
        overall_by_mode[mode] = {
            "total_fpr": round(b_fpr, 4) if b_fpr is not None else None,
            "total_fnr": round(b_fnr, 4) if b_fnr is not None else None,
            "tp": btp, "fp": bfp, "fn": bfn, "tn": btn,
            "report_count": b.get("count", 0),
        }
    # 汇总（全部 mode 合并，兼容旧前端字段）
    tp = sum((reports.get(m, {}) or {}).get("tp", 0) for m in ("runtime", "dev", "unknown"))
    fp = sum((reports.get(m, {}) or {}).get("fp", 0) for m in ("runtime", "dev", "unknown"))
    fn = sum((reports.get(m, {}) or {}).get("fn", 0) for m in ("runtime", "dev", "unknown"))
    tn = sum((reports.get(m, {}) or {}).get("tn", 0) for m in ("runtime", "dev", "unknown"))
    total_fpr = (fp / (tp + fp)) if (tp + fp) > 0 else None
    total_fnr = (fn / (tp + fn)) if (tp + fn) > 0 else None

    # 2. DTS 聚合（误报消减 + 交叉矩阵 + agent 明细）
    agg = _query_dts_aggregate()
    eliminated = agg.get("eliminated") or {}
    eliminated_by_mode = agg.get("eliminated_by_mode") or {}

    # 修复后误报率 = 误报消减后的误报率：原始 FP/(TP+FP) 中，
    # 回归确认已消除（passed）与无回归关单（no_regression）的 FP
    # 都视为 agent 已修复、不再上报，离开 TP+FP 口径：
    #   修复后误报率 = (FP - 已消减) / (TP + FP - 已消减)
    # 漏报同理（FN 已消减 = 漏报已修复）。分母为 0 时 NA。
    def _post_rates(tp_n: int, fp_n: int, fn_n: int, elim: dict):
        e_fp = int(elim.get("FP") or 0)
        e_fn = int(elim.get("FN") or 0)
        d_fp = tp_n + fp_n - e_fp
        d_fn = tp_n + fn_n - e_fn
        p_fpr = ((fp_n - e_fp) / d_fp) if d_fp > 0 and fp_n >= e_fp else None
        p_fnr = ((fn_n - e_fn) / d_fn) if d_fn > 0 and fn_n >= e_fn else None
        return p_fpr, p_fnr, e_fp, e_fn

    post_fpr, post_fnr, g_e_fp, g_e_fn = _post_rates(tp, fp, fn, eliminated)
    # 按 eval_mode 分别计算，不再把全局值广播给所有模式
    for mode in ("runtime", "dev", "unknown"):
        b = reports.get(mode, {}) or {}
        m_tp = int(b.get("tp", 0))
        m_fp = int(b.get("fp", 0))
        m_fn = int(b.get("fn", 0))
        m_fpr, m_fnr, e_fp, e_fn = _post_rates(
            m_tp, m_fp, m_fn, eliminated_by_mode.get(mode) or {})
        overall_by_mode[mode]["post_fpr"] = m_fpr
        # 运行态没有漏报基线，不提供回归后漏报率
        overall_by_mode[mode]["post_fnr"] = (
            None if mode == "runtime" else m_fnr)
        # 分子分项：原始误报/漏报数、已消除数、剩余数
        overall_by_mode[mode]["post_fp_total"] = m_fp
        overall_by_mode[mode]["post_fp_eliminated"] = e_fp
        overall_by_mode[mode]["post_fp_remaining"] = m_fp - e_fp
        overall_by_mode[mode]["post_fn_total"] = m_fn
        overall_by_mode[mode]["post_fn_eliminated"] = e_fn
        overall_by_mode[mode]["post_fn_remaining"] = m_fn - e_fn

    # 3. agent 明细：一张合并表，分组表头区分两段口径（各段行内严格可加和）。
    #    平台人工确认段：人工确认问题数 = 确认漏洞 + 确认非误报 + 确认误报，
    #        误报率 = 确认误报/(确认漏洞+确认误报)（与报表页口径一致）；
    #    DTS 问题单段：问题单数 = 回归通过 + 无回归关单 + 无法归因 + 待修复，
    #        修复率 = 已修复/问题单数。评测 case 口径（TP/FP）不进 agent 表。
    #    平台数据不分评测模式（两模式同值）；验证 agent 不展示；
    #    agent 归并后两段键一致，按行合并（无该段数据时各列为 0/NA）。
    platform_stats = _platform_stats_by_agent()
    agg_agent_by_mode = agg.get("agent_detail_by_mode") or {}
    agent_detail_by_mode: dict[str, list] = {}
    for mode in ("runtime", "dev", "unknown"):
        issue_map: dict[str, dict] = {}
        for r in (agg_agent_by_mode.get(mode) or []):
            agent = r.get("agent")
            # 漏洞验证 agent（webvuln_verify/cvuln_verify）是后端验证链路
            # 的一环，不是被测评的产出方，不在明细中展示。
            if agent in ("webvuln_verify", "cvuln_verify"):
                continue
            total = int(r.get("issues") or 0)
            fixed = (int(r.get("passed") or 0)
                     + int(r.get("no_regression") or 0)
                     + int(r.get("unattributable") or 0))
            issue_map[agent] = {
                "issues": total,
                "passed": int(r.get("passed") or 0),
                "no_regression": int(r.get("no_regression") or 0),
                "unattributable": int(r.get("unattributable") or 0),
                "pending": int(r.get("pending") or 0),
                "fix_rate": (fixed / total) if total > 0 else None,
            }
        # 核心四 agent 必显示（无数据用 0），其余按实际数据并集
        agents = ["turing", "argo", "secmate", "dataflow"]
        agents += [a for a in platform_stats if a not in agents]
        agents += [a for a in issue_map if a not in agents]
        rows = []
        for at in agents:
            st = platform_stats.get(at) or {}
            iv = issue_map.get(at) or {}
            cv = int(st.get("confirmed_vulnerable") or 0)
            cfp = int(st.get("confirmed_fp") or 0)
            denom = cv + cfp
            total = int(iv.get("issues") or 0)
            # 已修复 = 回归通过 + 无回归关单；无法归因与待修复计入未修复
            fixed = (int(iv.get("passed") or 0)
                     + int(iv.get("no_regression") or 0))
            # 已修复（消减）= 回归通过 + 无回归关单（与 KPI 卡口径一致，
            # 不含无法归因）；修复后误报率在人工确认口径上扣减。
            e_fix = (int(iv.get("passed") or 0)
                     + int(iv.get("no_regression") or 0))
            row = {
                "agent": at,
                "confirmed_total": int(st.get("confirmed_total") or 0),
                "confirmed_vulnerable": cv,
                "confirmed_not_vulnerable": int(
                    st.get("confirmed_not_vulnerable") or 0),
                "confirmed_fp": cfp,
                "fpr": (cfp / denom) if denom > 0 else None,
                "post_eliminated": e_fix,
                "post_fpr": ((cfp - e_fix) / (denom - e_fix))
                if (denom - e_fix) > 0 and cfp >= e_fix else None,
                "issues": total,
                "passed": int(iv.get("passed") or 0),
                "no_regression": int(iv.get("no_regression") or 0),
                "unattributable": int(iv.get("unattributable") or 0),
                "pending": int(iv.get("pending") or 0),
                "fix_rate": (fixed / total) if total > 0 else None,
            }
            # 两段都无数据的非核心 agent 不展示——过滤测试/未知键
            # （如 sdr_master、xxxxxx）；核心四 agent 始终显示（0 值）。
            if (row["confirmed_total"] == 0 and row["issues"] == 0
                    and at not in ("turing", "argo", "secmate", "dataflow")):
                continue
            rows.append(row)
        rows.sort(key=lambda x: (-x["confirmed_total"], -x["issues"]))
        agent_detail_by_mode[mode] = rows

    # 运行态 KPI 卡统一为平台人工确认口径（与 Agent 明细表左段/报表页
    # 同数）：误报率 = 确认误报/(确认漏洞+确认误报)；修复后误报率在该
    # 口径上扣减已修复（回归通过+无回归关单，不含无法归因）。
    # 旧「评测上报口径」（FP/(TP+FP)，分母只是进评测的 case）与表内
    # 数字口径不同，易被误读为算错，故不再作为运行态 KPI。
    # 开发态基线无平台人工确认（漏洞中心/V-Bench），保持评测口径。
    p_cv = sum(int(s.get("confirmed_vulnerable") or 0)
               for s in platform_stats.values())
    p_cfp = sum(int(s.get("confirmed_fp") or 0)
                for s in platform_stats.values())
    p_denom = p_cv + p_cfp
    p_e_fix = sum(int(r.get("post_eliminated") or 0)
                  for r in agent_detail_by_mode.get("runtime", []))
    _rt = overall_by_mode["runtime"]
    _rt["platform_vulnerable"] = p_cv
    _rt["platform_fp"] = p_cfp
    _rt["platform_denom"] = p_denom
    _rt["platform_fpr"] = (round(p_cfp / p_denom, 4)
                           if p_denom > 0 else None)
    _rt["platform_post_denom"] = p_denom - p_e_fix
    _rt["platform_post_fp"] = p_cfp - p_e_fix
    _rt["platform_post_eliminated"] = p_e_fix
    _rt["platform_post_fpr"] = (
        round((p_cfp - p_e_fix) / (p_denom - p_e_fix), 4)
        if (p_denom - p_e_fix) > 0 and p_cfp >= p_e_fix else None)

    now_cst = datetime.now(timezone(timedelta(hours=8)))
    try:
        eval_counts = _eval_status_counts()
    except Exception as e:
        log("DASHBOARD", f"查询评测状态计数失败: {e}")
        eval_counts = {"total": 0, "by_status": {}}
    return {
        "evaluations": eval_counts,
        "overall": {
            "runtime": overall_by_mode.get("runtime", {}),
            "dev": overall_by_mode.get("dev", {}),
            "unknown": overall_by_mode.get("unknown", {}),
            "total_fpr": round(total_fpr, 4) if total_fpr is not None else None,
            "total_fnr": round(total_fnr, 4) if total_fnr is not None else None,
            "post_fpr": post_fpr,
            "post_fnr": post_fnr,
            "post_fp_total": int(fp),
            "post_fp_eliminated": g_e_fp,
            "post_fp_remaining": int(fp) - g_e_fp,
            "post_fn_total": int(fn),
            "post_fn_eliminated": g_e_fn,
            "post_fn_remaining": int(fn) - g_e_fn,
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "tn": tn,
            "report_count": len(reports),
        },
        "agent_detail": agent_detail_by_mode,
        "cause_agent_matrix": agg.get("cause_agent_matrix", {}),
        "annotation_analysis": _aggregate_annotation_analysis(summaries),
        "knowledge_eval": _aggregate_knowledge_eval(summaries),
        "breakpoint_matrix": _aggregate_breakpoints(summaries),
        "dts": agg.get("dts", {}),
        "updated_at": now_cst.strftime("%Y-%m-%d %H:%M:%S"),
    }
