"""HIS 源在 INGESTING 阶段的数据读取。

- 原始数据 / 基线都来自 his_case 快照（手工全量拉取时落库）。
- 基线 = 同任务的人工确认 case；详情在测评启动时用内存 Cookie 拉取，
  拉完即离线解析。Cookie 失效时抛 ``HisAuthExpired``，由编排器标记 FAILED。
"""
from __future__ import annotations

import json

from ..infra.db_utils import db_query as _db_query
from ...infrastructure import his_client

_COLS = ("case_id", "global_vuln_id", "project_id", "source_task_id", "title",
         "summary", "engine_result", "tool_severity", "current_stage",
         "current_status", "validation_result", "human_confirmation",
         "false_positive_group", "false_positive_reason", "updated_at")


def _load_rows(task_id: str) -> list[dict]:
    def _do(cur):
        cur.execute(
            "SELECT " + ", ".join(_COLS) + " FROM his_case "
            "WHERE source_task_id=%s ORDER BY updated_at DESC", (task_id,))
        return [dict(zip(_COLS, r)) for r in cur.fetchall()]
    return _db_query(_do) or []


def _hc(row: dict) -> dict:
    hc = row.get("human_confirmation")
    if isinstance(hc, str):
        try:
            hc = json.loads(hc)
        except Exception:
            hc = None
    return hc or {}


def _alert_case(row: dict) -> dict:
    hc = _hc(row)
    label = str(hc.get("result") or "").strip().lower()
    if label == "vulnerable":
        validation = "vulnerable"
    elif label == "not_vulnerable":
        validation = "not_vulnerable"
    else:
        validation = ""
    return {
        "id": row["case_id"],
        "title": row.get("title") or "",
        "summary": row.get("summary") or "",
        "engine_result": row.get("engine_result") or "",
        "tool_severity": row.get("tool_severity") or "",
        "validation_result": validation,
        "current_stage": "finished" if hc else "receive",
        "current_status": "finished" if hc else "pending",
        "human_confirmation": hc or None,
        "false_positive_group": row.get("false_positive_group") or "",
        "false_positive_reason": row.get("false_positive_reason") or "",
        "updated_at": row.get("updated_at") or "",
        "source_task_id": row.get("source_task_id") or "",
    }


def load_alert_data(project_id: str, task_id: str) -> dict:
    """HIS 任务的原始数据（等价于漏洞中心 alert_center 摘要）。"""
    rows = _load_rows(task_id)
    cases = [_alert_case(r) for r in rows]
    counts = {"vulnerable": 0, "not_vulnerable": 0, "inconclusive": 0, "pending": 0}
    for c in cases:
        key = c["validation_result"] or "pending"
        counts[key if key in counts else "pending"] += 1
    return {
        "source_task_ids": [task_id],
        "project_ids": [project_id],
        "total": len(cases),
        "counts": counts,
        "cases": cases,
    }


def _task_tenant(task_id: str) -> str:
    def _do(cur):
        cur.execute("SELECT tenant_id FROM his_task_summary WHERE task_id=%s",
                    (task_id,))
        row = cur.fetchone()
        return str(row[0] or "") if row else ""
    try:
        return _db_query(_do)
    except Exception:
        return ""


def build_baseline(project_id: str, task_id: str) -> dict:
    """同任务人工确认 case → case_details（测评启动时补详情）。"""
    rows = _load_rows(task_id)
    case_details: dict[str, dict] = {}
    tenant_id = _task_tenant(task_id)
    # 详情接口也按会话租户隔离：切到任务所属租户，拉完自动切回
    with his_client.tenant_scope(tenant_id):
        for row in rows:
            hc = _hc(row)
            label = str(hc.get("result") or "").strip().lower()
            if label not in ("vulnerable", "not_vulnerable"):
                continue
            fpg = row.get("false_positive_group") or ""
            if fpg == "non_fp":
                continue
            expected = "VULNERABLE" if label == "vulnerable" else "NON_VULNERABLE"
            cid = row.get("case_id") or ""
            if not cid:
                continue
            detail = his_client.get_case_detail(cid)
            if not detail:
                detail = {}
            if not detail.get("humanConfirmation") and hc:
                detail["humanConfirmation"] = hc
            detail.setdefault("id", cid)
            bm = his_client.case_to_benchmark(detail, expected)
            case_details[cid] = {
                "description": bm.get("description") or "",
                "summary": detail.get("summary") or row.get("summary") or "",
                "vuln_title": bm.get("vuln_title") or "",
                "vuln_type": bm.get("vuln_type") or "",
                "expected_label": expected,
                "source_file": bm.get("source_file") or "",
                "source_function": bm.get("source_function") or "",
                "source_line": bm.get("source_line") or "",
                "locator": bm.get("locator") or "",
                "false_positive_group": bm.get("false_positive_group") or "",
                "false_positive_reason": bm.get("false_positive_reason") or "",
                "human_confirmation_summary": bm.get("human_confirmation_summary") or "",
                "human_confirmation_operator": bm.get("human_confirmation_operator") or "",
                "human_confirmation_confirmed_at":
                    bm.get("human_confirmation_confirmed_at") or "",
                "updated_at": bm.get("updated_at") or "",
            }
    return case_details
