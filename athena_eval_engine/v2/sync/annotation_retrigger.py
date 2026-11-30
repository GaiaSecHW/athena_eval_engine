"""人工标注变化 → 定向全量重分析（运行态）。

运行态评测的基线就是 agent 自己上报的 case（人工标注）。采集轮
（06:00 / 12:00 / 17:00）按**项目级 case 最后更新时间**做门禁：

- 项目 case 的 ``max(updated_at)`` 没有大于上次记录 → 没有 case 更新 → 跳过；
- 有更新 → 拉项目 case 明细，与评测 INGESTING 时的逐 case 标注快照
  （``evaluation_summary.baseline_annotations``）比对，得到变化的 case_id；
- 对变化的 case：定向清根因缓存（``cleanup_case_cache``）+ 触发增量重跑
  （``retry force=True``）——变化的 case 缓存未命中，完整重分析；未变的复用。

开发态基线固定（不涉及人工标注），只处理运行态。

存量兼容：没有逐 case 快照的老评测，首次检测时用**当前标注**回填基线
（上线前的历史变化忽略），不触发重跑。

与自动创建测评共用开关 ``auto_eval_enabled``。
"""
from __future__ import annotations

import hashlib
import json

from ..infra.db_utils import db_query as _db_query
from ..infra.log_util import log

_MAX_PER_ROUND = 10          # 单轮最多触发的评测数（防雪崩）
_TERMINAL = ("COMPLETED", "COMPLETED_WITH_WARNINGS", "FAILED", "CANCELLED")


# ── 项目水位线 ────────────────────────────────────────

def _norm_ts(ts) -> str:
    """统一时间戳为 ``YYYY-MM-DD HH:MM:SS`` 便于字符串比较。

    API 返回 ``2026-11-30T03:08:13+00:00``，DB DATETIME 返回
    ``2026-11-30 03:08:13.000``——直接比字符串会因 ``T``/空格/时区
    后缀不一致而错判。统一截到秒（UTC，与应用存储口径一致）。
    """
    s = str(ts or "").strip().replace("T", " ")
    return s[:19] if s else ""


def _load_watermarks() -> dict[str, str]:
    """读取项目级 case 最后更新时间（project_id → 归一化时间戳）。"""
    def _do(cur):
        cur.execute(
            "SELECT project_id, case_updated_at FROM project_case_watermark")
        return {str(r[0]): _norm_ts(r[1]) for r in cur.fetchall()}
    try:
        return _db_query(_do) or {}
    except Exception:
        # 表未建（迁移未执行）时降级为空，不阻断采集
        return {}


def _save_watermark(project_id: str, ts: str) -> None:
    """记录项目级 case 最后更新时间（处理成功后推进）。"""
    def _do(cur):
        cur.execute(
            "INSERT INTO project_case_watermark (project_id, case_updated_at) "
            "VALUES (%s, %s) "
            "ON DUPLICATE KEY UPDATE "
            "case_updated_at=VALUES(case_updated_at), checked_at=NOW(3)",
            (project_id, _norm_ts(ts) or None))
        cur.execute("SELECT 1")
    _db_query(_do)


# ── 评测与标注快照 ────────────────────────────────────

def _completed_runtime_evaluations() -> list[dict]:
    """已完成运行态评测（含无快照的老评测——首次检测时回填基线）。"""
    def _do(cur):
        cur.execute(
            "SELECT es.evaluation_id, es.project_id, es.task_id, "
            "       es.baseline_annotations "
            "FROM evaluation_summary es "
            "JOIN evaluation e ON e.evaluation_id = es.evaluation_id "
            "WHERE es.eval_mode = 'runtime' "
            "  AND e.evaluation_status IN "
            "      ('COMPLETED','COMPLETED_WITH_WARNINGS') "
            "  AND es.project_id <> '' AND es.task_id <> ''")
        cols = ["evaluation_id", "project_id", "task_id",
                "baseline_annotations"]
        return [dict(zip(cols, r)) for r in cur.fetchall()]
    return _db_query(_do) or []


def _norm_summary(text) -> str:
    """人工标注理由归一化：去首尾空白 + 压缩连续空白。"""
    return " ".join(str(text or "").split())


def _snapshot_from_cases(cases: list[dict]) -> dict[str, dict]:
    """漏洞中心 case 列表 → 逐 case 标注快照。

    只记录分析真正消费的人工标注字段（与 orchestrator 的
    ``_build_baseline_annotations`` 同构）：
    - r: VULNERABLE / NON_VULNERABLE
    - g: false_positive_group
    - h: human_confirmation.summary 归一化后的 md5
    - c: human_confirmation.confirmed_at（展示/审计）
    - u: case.updated_at（水位线/审计）
    """
    out: dict[str, dict] = {}
    for c in (cases or []):
        cid = str(c.get("id") or "")
        if not cid:
            continue
        hc = c.get("human_confirmation") or {}
        if not hc:
            # 未人工确认的 case 不在基线
            continue
        result = str(hc.get("result") or "")
        if result == "vulnerable":
            r = "VULNERABLE"
        elif result == "not_vulnerable":
            r = "NON_VULNERABLE"
        else:
            continue
        # 与运行态基线口径一致（orchestrator INGESTING）：
        # 只取 finished + vulnerable/not_vulnerable，排除 non_fp
        # （人工确认不是漏洞且不算误报，不参与分析）。
        if str(c.get("current_stage") or "") != "finished":
            continue
        if str(hc.get("false_positive_group") or "") == "non_fp":
            continue
        summary = _norm_summary(hc.get("summary"))
        out[cid] = {
            "r": r,
            "g": str(hc.get("false_positive_group") or ""),
            "h": (hashlib.md5(summary.encode("utf-8")).hexdigest()
                  if summary else ""),
            "c": str(hc.get("confirmed_at") or ""),
            "u": str(c.get("updated_at") or ""),
        }
    return out


def _sig_map(snapshot: dict) -> dict[str, tuple]:
    """快照 → 比较签名 {case_id: (r, g, h)}。"""
    return {cid: (v.get("r", ""), v.get("g", ""), v.get("h", ""))
            for cid, v in (snapshot or {}).items()}


def _parse_baseline(raw) -> dict:
    if isinstance(raw, dict):
        return raw
    if not raw:
        return {}
    try:
        data = json.loads(raw)
        return data if isinstance(data, dict) else {}
    except (json.JSONDecodeError, TypeError):
        return {}


def _diff_changed(baseline: dict, current: dict) -> list[str]:
    """逐 case 比对：新增 / 移出 / 内容（结论/误报组/理由）变化。"""
    b = _sig_map(baseline)
    c = _sig_map(current)
    return sorted(cid for cid in (set(b) | set(c))
                  if b.get(cid) != c.get(cid))


def _save_baseline_annotations(evaluation_id: str, snapshot: dict) -> None:
    """回填存量评测的逐 case 标注基线。"""
    def _do(cur):
        cur.execute(
            "UPDATE evaluation_summary SET baseline_annotations=%s "
            "WHERE evaluation_id=%s",
            (json.dumps(snapshot or {}, ensure_ascii=False), evaluation_id))
        cur.execute("SELECT 1")
    _db_query(_do)


def _reconcile_stale_issues(evaluation_id: str, cases: list[dict]) -> int:
    """存量回填：按当前人工标注把"标注已翻转"的旧单标记失效。

    只用于首次回填（无快照的老评测）——正常重跑由 pipeline 的
    ``invalidate_stale_dts_issues`` 按 outcome 处理。这里只看人工标注
    结论（运行态基线就是 agent 自己上报的 case）：
    - FP 单：case 已不是「非漏洞」→ 失效；
    - FN 单：case 已不是「漏洞」→ 失效。
    返回失效条数。
    """
    from ..persistence.dts_repo import list_dts_issues

    label: dict[str, str] = {}
    for c in (cases or []):
        cid = str(c.get("id") or "")
        hc = c.get("human_confirmation") or {}
        if not cid or not hc:
            continue
        # 非基线口径（非 finished / non_fp）→ 视为"移出基线"
        if str(c.get("current_stage") or "") != "finished":
            continue
        if str(hc.get("false_positive_group") or "") == "non_fp":
            continue
        label[cid] = str(hc.get("result") or "")

    rows, _total = list_dts_issues(evaluation_id=evaluation_id, limit=100000)
    updates: list[tuple[str, str]] = []
    for r in rows:
        cid = str(r.get("case_id") or "")
        status = str(r.get("status") or "")
        if not cid or status == "invalid":
            continue
        ct = str(r.get("case_type") or "")
        cur_label = label.get(cid, "")
        reason = ""
        if ct == "FP" and cur_label != "not_vulnerable":
            reason = ("标注翻转：该 case 已由「误报」改判「漏洞」，"
                      "原问题单失效" if cur_label == "vulnerable"
                      else "标注变化：该 case 已移出人工确认基线，原问题单失效")
        elif ct == "FN" and cur_label != "vulnerable":
            reason = ("标注翻转：该 case 已由「漏报」改判「非漏洞」，"
                      "原问题单失效" if cur_label == "not_vulnerable"
                      else "标注变化：该 case 已移出人工确认基线，原问题单失效")
        dts_id = str(r.get("dts_id") or "")
        if reason and dts_id:
            updates.append((dts_id, reason))
    if not updates:
        return 0

    def _do(cur):
        for dts_id, reason in updates:
            cur.execute(
                "UPDATE dts_issue SET status='invalid', invalid_reason=%s, "
                "invalidated_at=NOW(3) WHERE dts_id=%s",
                (reason, dts_id))
        return len(updates)

    n = _db_query(_do)
    log("RETRIGGER", f"{evaluation_id} 存量旧单失效: {n} 条")
    return n


# ── 触发重跑 ──────────────────────────────────────────

def _task_running(task_id: str, exclude_eid: str) -> bool:
    """同一任务是否已有运行中的评测（避免并发重跑写冲突）。"""
    terminal = ",".join(["%s"] * len(_TERMINAL))

    def _do(cur):
        cur.execute(
            "SELECT COUNT(*) FROM evaluation e "
            "JOIN evaluation_snapshot s "
            "  ON s.evaluation_id = e.evaluation_id "
            "WHERE e.evaluation_id <> %s "
            "  AND e.evaluation_status NOT IN (" + terminal + ") "
            "  AND JSON_UNQUOTE(JSON_EXTRACT(s.config_json, "
            "      '$.manifest.kg_task_id')) = %s",
            (exclude_eid, *_TERMINAL, task_id))
        return int(cur.fetchone()[0] or 0) > 0

    try:
        return _db_query(_do)
    except Exception as e:
        log("RETRIGGER", f"任务运行态检查失败 task={task_id}: {e}")
        return True  # 查不清就不触发，保守处理


def _trigger_retry(evaluation_id: str) -> bool:
    """触发该评测的增量重跑（复用 retry 路由：全部门禁 + 报告归档 +
    重跑提交；RCA per-case 缓存保证只重分析被清缓存的 case）。"""
    try:
        from ...api.routes.evaluations import retry_evaluation
        retry_evaluation(evaluation_id, force=True)
        return True
    except Exception as e:
        log("RETRIGGER", f"{evaluation_id} 触发定向重分析失败: {e}")
        return False


def _cleanup_cache(task_id: str, case_ids: list[str]) -> None:
    """定向删除指定 case 的根因缓存（保证这些 case 完整重分析）。"""
    if not case_ids:
        return
    try:
        from ..lifecycle.root_cause_analyzer import cleanup_case_cache
        cleanup_case_cache(task_id, case_ids)
    except Exception as e:
        log("RETRIGGER", f"定向清缓存失败 task={task_id}: {e}")


def _record_all_project_watermarks(known: dict[str, str],
                                   exclude: set[str]) -> int:
    """给「没有已完成运行态评测」的项目也记录 case 更新时间水位。

    需求口径：每个项目都要记录 case 最后更新时间。有评测的项目由检测
    主流程推进水位（有未处理变化时不能推进）；无评测项目这里直接记录
    （采集轮刚同步过 project_task_summary，全部项目 ID 从该表取）。
    ``known``：已记录过水位的项目；``exclude``：有评测的项目（其水位
    由检测主流程管理，这里不能代写——否则会把未处理的变化冲掉）。
    """
    from concurrent.futures import ThreadPoolExecutor

    def _all_projects() -> list[str]:
        def _do(cur):
            cur.execute("SELECT DISTINCT project_id FROM project_task_summary")
            return [str(r[0]) for r in cur.fetchall() if r[0]]
        try:
            return _db_query(_do) or []
        except Exception:
            return []

    projects = [p for p in _all_projects()
                if p not in known and p not in exclude]
    if not projects:
        return 0

    def _fetch(pid):
        from ...infrastructure.vuln_center_client import (
            get_project_case_updated_at,
        )
        try:
            return pid, _norm_ts(get_project_case_updated_at(pid)) or None
        except Exception:
            return pid, None

    n = 0
    with ThreadPoolExecutor(max_workers=8) as pool:
        for pid, ts in pool.map(_fetch, projects):
            if not ts:
                continue
            try:
                _save_watermark(pid, ts)
                n += 1
            except Exception as e:
                log("RETRIGGER", f"项目 {pid} 水位保存失败: {e}")
    return n


# ── 入口 ──────────────────────────────────────────────

def run_after_sync(force: bool = False) -> dict:
    """采集线程每轮采集完成后调用：人工标注变化的运行态评测定向重分析。

    开关与自动创建共用 ``auto_eval_enabled``；按项目级 case 更新时间做
    门禁；单轮最多触发 ``_MAX_PER_ROUND`` 个。

    ``force=True`` 供 system 页「立即执行一轮」使用：忽略开关与水位门禁，
    让手动触发能真正重跑当前已变化的评测（同任务运行中仍会跳过）。
    """
    if not force:
        from .auto_eval import is_enabled
        if not is_enabled():
            return {"skipped": "disabled"}

    watermarks = _load_watermarks()

    evals = _completed_runtime_evaluations()
    if not evals:
        # 无可检测评测：仍按需求给全部项目记录水位（首轮补齐）
        recorded = _record_all_project_watermarks(watermarks, set())
        log("RETRIGGER", f"无可检测评测，水位补记 {recorded} 个项目")
        return {"projects": 0, "changed": 0, "triggered": 0,
                "backfilled": 0, "watermarks_recorded": recorded}

    by_project: dict[str, list[dict]] = {}
    for ev in evals:
        by_project.setdefault(ev["project_id"], []).append(ev)

    from ...infrastructure.vuln_center_client import (
        get_project_case_updated_at, list_project_cases,
    )

    triggered = 0
    considered = 0
    backfilled = 0
    projects_checked = 0

    for project_id, evs in by_project.items():
        if considered >= _MAX_PER_ROUND:
            log("RETRIGGER", f"单轮触发上限 {_MAX_PER_ROUND}，剩余项目顺延")
            break
        try:
            max_upd = _norm_ts(get_project_case_updated_at(project_id))
        except Exception as e:
            log("RETRIGGER", f"项目 {project_id} 取 case 更新时间失败: {e}")
            continue
        wm = watermarks.get(project_id, "")
        if not force and wm and max_upd and max_upd <= wm:
            continue
        if not max_upd:
            # 项目当前无任何人工确认 case（全量取消确认/查询异常返回空）：
            # 无法区分"真空"与"异常空"，跳过整个项目——绝不能让所有评测
            # 走"空基线"分支把全部问题单批量标记失效。
            log("RETRIGGER", f"项目 {project_id} 无人工确认 case，跳过")
            continue
        try:
            cases = list_project_cases(project_id)
        except Exception as e:
            log("RETRIGGER", f"项目 {project_id} 拉 case 明细失败: {e}")
            continue
        projects_checked += 1

        by_task: dict[str, list[dict]] = {}
        for c in cases:
            st = c.get("source_task") or {}
            tid = str(st.get("task_id") or "")
            if tid:
                by_task.setdefault(tid, []).append(c)
        if cases and not by_task:
            # 有 case 但全部映射不到 task_id（响应结构异常）——同样不能
            # 走"空基线"分支批量失效，记日志跳过
            log("RETRIGGER",
                f"项目 {project_id} case 全部无法映射 task_id，跳过")
            continue

        project_changed = 0
        for ev in evs:
            eid = ev["evaluation_id"]
            tid = ev["task_id"]
            task_cases = by_task.get(tid, [])
            current = _snapshot_from_cases(task_cases)
            if not current:
                # 该任务当前没有任何人工确认 case（全部取消确认/任务删除）：
                # 不触发重跑（空基线必然失败），只把旧单标记失效并推进水位。
                try:
                    _reconcile_stale_issues(eid, [])
                except Exception as e:
                    log("RETRIGGER", f"{eid} 空基线旧单失效失败: {e}")
                continue
            baseline = _parse_baseline(ev.get("baseline_annotations"))
            if not baseline:
                # 存量回填：用当前标注作为基线，不触发（上线前历史变化忽略）；
                # 同时按当前标注把"已翻转"的旧单标记失效。
                try:
                    _save_baseline_annotations(eid, current)
                    _reconcile_stale_issues(eid, task_cases)
                    backfilled += 1
                except Exception as e:
                    log("RETRIGGER", f"{eid} 基线回填失败: {e}")
                continue
            changed = _diff_changed(baseline, current)
            if not changed:
                continue
            project_changed += 1
            if considered >= _MAX_PER_ROUND:
                log("RETRIGGER", f"单轮触发上限 {_MAX_PER_ROUND}，剩余顺延")
                break
            considered += 1
            if _task_running(tid, eid):
                log("RETRIGGER", f"{eid}: 同任务已有运行中评测，本轮跳过")
                continue
            _cleanup_cache(tid, changed)
            if _trigger_retry(eid):
                triggered += 1
                log("RETRIGGER",
                    f"{eid}: 人工标注变化 {len(changed)} 个 case，"
                    f"已触发定向重分析")
            else:
                log("RETRIGGER", f"{eid}: 触发重跑失败，下轮重试")

        # 只有"没有检测到变化"才推进水位；有变化/回填的等重跑完成、
        # 基线更新后再推进（失败也能下轮重试，不会丢变化）。
        if project_changed == 0 and max_upd:
            try:
                _save_watermark(project_id, max_upd)
            except Exception as e:
                log("RETRIGGER", f"项目 {project_id} 水位保存失败: {e}")

    # 需求口径"每个项目都记录"：无评测项目的水位补记（有评测项目的
    # 水位由上方检测流程管理，不能代写——否则会把未处理的变化冲掉）。
    try:
        recorded = _record_all_project_watermarks(
            watermarks, set(by_project.keys()))
    except Exception as e:
        recorded = 0
        log("RETRIGGER", f"水位补记失败: {e}")

    log("RETRIGGER",
        f"运行完成: 检查项目 {projects_checked} 个, 变化 {considered} 个, "
        f"触发 {triggered} 个, 回填 {backfilled} 个, 水位补记 {recorded} 个")
    return {"projects": projects_checked, "changed": considered,
            "triggered": triggered, "backfilled": backfilled,
            "watermarks_recorded": recorded}
