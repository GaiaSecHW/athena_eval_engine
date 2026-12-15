"""HIS 源自动测评 — 复用现有 auto_eval 的阈值配置，候选读 his_task_summary。

触发：
- 全量拉取成功后自动跑一轮（只针对本次成功项目）；
- System 页「立即再跑一轮」手动触发（force）。

HIS 只能运行态（eval_mode=runtime）；基线取同任务的人工确认 case；不走
``/api/v1/evaluations`` 的界面创建门禁，由本模块直接调用 ``es.create``。
"""
from __future__ import annotations

import json
import os
import threading
from datetime import datetime, timedelta, timezone

from ..infra.db_utils import db_query as _db_query
from ..infra.log_util import log
from . import auto_eval
from ...config_loader import DATA_ROOT
from ..infra.env_region import resolve_his_region

_TAG = "HIS_AUTO_EVAL"
_LAST_RUN_KEY = "his_auto_eval_last_run"
_lock = threading.Lock()
_running = False


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def get_last_run() -> dict:
    def _do(cur):
        cur.execute("SELECT config_value FROM system_config WHERE config_key=%s",
                    (_LAST_RUN_KEY,))
        row = cur.fetchone()
        return (row[0] or "") if row else ""
    try:
        raw = _db_query(_do)
        return json.loads(raw) if raw else {}
    except Exception:
        return {}


def _record_last_run(summary: dict) -> None:
    def _do(cur):
        cur.execute(
            "INSERT INTO system_config (config_key, config_value) VALUES (%s, %s) "
            "ON DUPLICATE KEY UPDATE config_value=VALUES(config_value)",
            (_LAST_RUN_KEY, json.dumps(summary, ensure_ascii=False)))
    try:
        _db_query(_do)
    except Exception as e:
        log(_TAG, f"固化运行结果失败: {e}")


def _load_candidates(config: dict, project_ids: list[str] | None) -> list[dict]:
    region = resolve_his_region()
    cutoff = (_now() - timedelta(days=config["max_finished_days"])) \
        .strftime("%Y-%m-%d 00:00:00")
    sql = (
        "SELECT project_id, task_id, name, source_paths FROM his_task_summary "
        "WHERE region=%s AND task_id<>'' AND vuln_total>0 "
        "AND display_status='completed' "
        "AND confirm_rate>=%s AND (confirmed_vulnerable+confirmed_fp)>0 "
        "AND confirmed_fp/(confirmed_vulnerable+confirmed_fp)>=%s "
        "AND finished_at>=%s ")
    params: list = [region, config["min_confirm_rate"], config["min_fpr"], cutoff]
    if project_ids:
        sql += "AND project_id IN (" + ",".join(["%s"] * len(project_ids)) + ") "
        params.extend(project_ids)
    sql += "ORDER BY project_id, task_id"

    def _do(cur):
        cur.execute(sql, params)
        cols = ["project_id", "task_id", "name", "source_paths"]
        return [dict(zip(cols, r)) for r in cur.fetchall()]
    return _db_query(_do)


def _resolve_source_paths(raw_paths, project_id: str) -> bool:
    """HIS 任务登记的源码目录是否存在（绝对路径优先，其次 DATA_ROOT 拼接）。"""
    try:
        paths = json.loads(raw_paths) if isinstance(raw_paths, str) else (raw_paths or [])
    except Exception:
        paths = []
    if not paths:
        return False
    root = os.path.abspath(DATA_ROOT)
    for p in paths:
        p = str(p or "").strip()
        if not p:
            continue
        candidates = [p] if os.path.isabs(p) else []
        candidates.append(os.path.join(root, str(project_id), p.lstrip("/")))
        for c in candidates:
            if os.path.isdir(c) and os.listdir(c):
                return True
    return False


def run_after_pull(batch_id: str, project_ids: list[str]) -> dict:
    """全量拉取成功后触发（只针对本次成功项目）。"""
    return _run(project_ids=list(project_ids), force=False, trigger="pull")


def run_once(force: bool = False) -> dict:
    """手动触发一轮（System 页面）。"""
    return _run(project_ids=None, force=force, trigger="manual")


def _run(project_ids: list[str] | None, force: bool, trigger: str) -> dict:
    global _running
    with _lock:
        if _running:
            return {"status": "running"}
        _running = True
    try:
        return _run_inner(project_ids, force, trigger)
    finally:
        with _lock:
            _running = False


def _run_inner(project_ids: list[str] | None, force: bool, trigger: str) -> dict:
    started = _now().strftime("%Y-%m-%d %H:%M:%S")
    config = auto_eval.get_config()
    if not force and not config["enabled"]:
        summary = {"at": started, "trigger": trigger, "enabled": False,
                   "skipped_run": "disabled", "created": 0}
        _record_last_run(summary)
        return summary

    candidates = _load_candidates(config, project_ids)
    created: list[str] = []
    skip_reasons: dict[str, str] = {}

    # 延迟导入：避免与 API 路由的循环依赖
    from ...api.routes.evaluations import (
        _assert_evaluation_slot_free, _run_eval, _submit_eval)
    from ...application import evaluation_service as es

    for cand in candidates:
        tid = cand["task_id"]
        pid = cand["project_id"]
        if not _resolve_source_paths(cand.get("source_paths"), pid):
            skip_reasons[tid] = "源码目录不存在或为空"
            continue
        try:
            _assert_evaluation_slot_free(tid, "runtime")
        except Exception as e:
            skip_reasons[tid] = str(e)[:120]
            continue

        eid = auto_eval._gen_evaluation_id()
        try:
            es.create(es.CreateRequest(
                evaluation_id=eid,
                evaluation_name=cand.get("name") or tid,
                kg_project_id=pid,
                kg_task_id=tid,
                source="his",
                benchmark_source="his",
                benchmark_set_id=pid,
                vc_source_task_id=tid,
                eval_mode="runtime",
            ))
            _submit_eval(eid, lambda _eid=eid: _run_eval(_eid, "EVAL FAILED"))
            created.append(eid)
            log(_TAG, f"自动创建成功: {tid} -> {eid}")
        except Exception as e:
            skip_reasons[tid] = str(e)[:120]
            log(_TAG, f"自动创建跳过: {tid}: {e}")

    summary = {
        "at": started,
        "trigger": trigger,
        "enabled": True,
        "config": {
            "min_confirm_rate": config["min_confirm_rate"],
            "max_finished_days": config["max_finished_days"],
            "min_fpr": config["min_fpr"],
        },
        "candidates": len(candidates),
        "created": len(created),
        "created_ids": created[:20],
        "skipped": len(skip_reasons),
        "skip_reasons": dict(list(skip_reasons.items())[:20]),
    }
    _record_last_run(summary)
    return summary
