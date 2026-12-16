"""HIS 源 API — System 页配置 Cookie、全量拉取、手动再跑一轮、结果查询。

凭证只在进程内存（``infrastructure.his_client``），本模块的响应绝不返回
Cookie/CSRF 原文；异常信息统一脱敏。
"""
from __future__ import annotations

import threading

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from ...infrastructure import his_client
from ..infra.db_utils import db_query as _db_query
from ..infra.env_region import current_env_name, resolve_his_region
from ..infra.log_util import log
from ..sync import auto_eval, his_auto_eval, his_sync

router = APIRouter(prefix="/api/v2/his", tags=["his"])
_TAG = "HIS_API"


class CredentialBody(BaseModel):
    cookie: str = ""
    csrf: str = ""


def _auto_eval_status() -> dict:
    cfg = auto_eval.get_config()
    return {**cfg, "last_run": his_auto_eval.get_last_run()}


def _summary() -> dict:
    region = resolve_his_region()

    def _do(cur):
        cur.execute(
            "SELECT COUNT(DISTINCT project_id), COUNT(*), "
            "COUNT(DISTINCT tenant_id), "
            "COALESCE(SUM(vuln_total),0), COALESCE(SUM(confirmed_vulnerable),0), "
            "COALESCE(SUM(confirmed_not_vulnerable),0), "
            "COALESCE(SUM(confirmed_fp),0) "
            "FROM his_task_summary WHERE region=%s", (region,))
        return cur.fetchone()

    try:
        projects, tasks, tenants, total, vuln, nonfp, fp = _db_query(_do)
    except Exception as e:
        log(_TAG, f"读取 HIS 汇总失败: {e}")
        return {}
    denom = int(vuln or 0) + int(fp or 0)
    confirmed_total = int(vuln or 0) + int(nonfp or 0) + int(fp or 0)
    total_cases = int(total or 0)
    return {
        "tenants": int(tenants or 0),
        "projects": int(projects or 0),
        "tasks": int(tasks or 0),
        "vuln_total": total_cases,
        "confirmed_vulnerable": int(vuln or 0),
        "confirmed_not_vulnerable": int(nonfp or 0),
        "confirmed_fp": int(fp or 0),
        "confirmed_total": confirmed_total,
        "confirm_rate": (confirmed_total / total_cases) if total_cases else None,
        "fpr": (int(fp or 0) / denom) if denom else None,
    }


@router.get("/status")
def get_status():
    return {
        "env_name": current_env_name(),
        "region": resolve_his_region(),
        "credential": his_client.credential_status(),
        "pull": his_sync.get_pull_status(),
        "latest": his_sync.latest_pull_info(),
        "auto_eval": _auto_eval_status(),
        "summary": _summary(),
    }


@router.get("/summary")
def get_summary():
    return {"region": resolve_his_region(), **_summary()}


@router.post("/credential")
def set_credential(body: CredentialBody):
    try:
        status = his_client.set_credential(body.cookie, body.csrf)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        log(_TAG, f"配置凭证失败: {his_client.redact_secrets(str(e))}")
        raise HTTPException(status_code=400, detail="配置凭证失败")
    return {"status": "ok", "credential": status}


@router.delete("/credential")
def clear_credential():
    his_client.clear_credential("用户手动清除")
    return {"status": "ok", "credential": his_client.credential_status()}


def _pull_bg():
    try:
        his_sync.run_full_pull()
    except his_client.HisAuthExpired:
        pass
    except Exception as e:
        log(_TAG, f"全量拉取失败: {his_client.redact_secrets(str(e))}")


@router.post("/pull")
def start_pull():
    if his_sync.get_pull_status().get("running"):
        raise HTTPException(status_code=409, detail="已有拉取任务在运行")
    if not his_client.has_credential():
        raise HTTPException(status_code=400,
                            detail="HIS Cookie 未配置，请先填写 Cookie 与 CSRF Token")
    threading.Thread(target=_pull_bg, name="his-pull", daemon=True).start()
    return {"status": "started"}


@router.get("/pull/status")
def pull_status():
    return {"pull": his_sync.get_pull_status(),
            "latest": his_sync.latest_pull_info()}


def _auto_eval_bg():
    try:
        his_auto_eval.run_once(force=True)
    except Exception as e:
        log(_TAG, f"HIS 自动测评失败: {his_client.redact_secrets(str(e))}")


@router.post("/auto-eval/run")
def run_auto_eval():
    threading.Thread(target=_auto_eval_bg, name="his-auto-eval",
                     daemon=True).start()
    return {"status": "started"}


@router.get("/auto-eval/status")
def auto_eval_status():
    return _auto_eval_status()


# ---------------------------------------------------------------------------
# 快照查询（页面展示）
# ---------------------------------------------------------------------------

@router.get("/filters")
def get_filters():
    """筛选项：HIS 任务类型（Agent）；HIS 无部门字段。"""
    region = resolve_his_region()

    def _do(cur):
        cur.execute(
            "SELECT DISTINCT task_type FROM his_task_summary "
            "WHERE region=%s AND task_type<>'' ORDER BY task_type", (region,))
        return [r[0] for r in cur.fetchall()]

    def _tenants(cur):
        cur.execute(
            "SELECT DISTINCT tenant_id, tenant_name FROM his_task_summary "
            "WHERE region=%s AND tenant_id<>'' ORDER BY tenant_name", (region,))
        return [{"tenant_id": r[0], "tenant_name": r[1]} for r in cur.fetchall()]

    try:
        agents = _db_query(_do)
        tenants = _db_query(_tenants)
    except Exception as e:
        log(_TAG, f"读取 HIS 筛选项失败: {e}")
        agents, tenants = [], []

    # 快照里还没有租户信息（旧数据/首次拉取前）时，从 HIS 实时补全租户名，
    # 保证「全部租户」下拉不是空的。
    try:
        user = his_client.get_current_user()
        uid = str(user.get("id") or "")
        if uid:
            known = {str(t.get("tenant_id") or "") for t in tenants}
            for t in his_client.list_tenants(uid):
                tid = str(t.get("tid") or "")
                if tid and tid not in known:
                    tenants.append({"tenant_id": tid,
                                    "tenant_name": str(t.get("name") or tid)})
            tenants.sort(key=lambda x: (x.get("tenant_name") or "", x.get("tenant_id") or ""))
    except Exception as e:
        log(_TAG, f"补全租户列表失败（使用快照）: {e}")

    return {"region": region, "agents": agents, "tenants": tenants,
            "departments": []}


@router.get("/tasks")
def list_tasks(project_id: str = "", project_name: str = "",
               task_name: str = "", owner: str = "", agent: str = "",
               tenant_id: str = "", department: str = "",
               vuln_nonzero: bool = False,
               finished_from: str = "", finished_to: str = "",
               sort_by: str = "started_at", sort_dir: str = "desc",
               page: int = 1, page_size: int = 20):
    region = resolve_his_region()
    page = max(1, int(page or 1))
    page_size = max(1, min(int(page_size or 20), 200))

    where = "WHERE region=%s "
    params: list = [region]
    if project_id:
        where += "AND project_id=%s "
        params.append(project_id)
    if project_name.strip():
        where += "AND project_name LIKE %s "
        params.append(f"%{project_name.strip()}%")
    if task_name.strip():
        where += "AND name LIKE %s "
        params.append(f"%{task_name.strip()}%")
    if owner.strip():
        where += "AND created_by LIKE %s "
        params.append(f"%{owner.strip()}%")
    if agent.strip():
        where += "AND task_type=%s "
        params.append(agent.strip())
    if tenant_id.strip():
        where += "AND tenant_id=%s "
        params.append(tenant_id.strip())
    if vuln_nonzero:
        where += "AND vuln_total>0 "
    if finished_from.strip():
        ff = finished_from.strip()
        where += "AND finished_at >= %s "
        params.append(ff if len(ff) > 10 else ff + " 00:00:00")
    if finished_to.strip():
        ft = finished_to.strip()
        where += "AND finished_at <= %s "
        params.append(ft if len(ft) > 10 else ft + " 23:59:59")

    sort_map = {
        "started_at": "started_at",
        "finished_at": "finished_at",
        "confirm_rate": "confirm_rate",
        "vuln_total": "vuln_total",
        "fpr": "(confirmed_fp/NULLIF(confirmed_vulnerable+confirmed_fp,0))",
    }
    col = sort_map.get(str(sort_by or "started_at"), "started_at")
    direction = "ASC" if str(sort_dir or "desc").lower() == "asc" else "DESC"

    cols = ["project_id", "project_name", "tenant_id", "tenant_name",
            "task_id", "name", "region",
            "task_type", "display_status", "started_at", "finished_at",
            "created_by", "vuln_total", "unconfirmed_count",
            "confirmed_vulnerable", "confirmed_not_vulnerable", "confirmed_fp",
            "confirm_rate", "pulled_at"]

    def _do(cur):
        cur.execute("SELECT COUNT(*) FROM his_task_summary " + where, params)
        total = int(cur.fetchone()[0] or 0)
        cur.execute(
            "SELECT " + ", ".join(cols) + " FROM his_task_summary " + where +
            f"ORDER BY {col} {direction}, task_id DESC LIMIT %s OFFSET %s",
            params + [page_size, (page - 1) * page_size])
        rows = []
        for r in cur.fetchall():
            d = dict(zip(cols, r))
            d["confirm_rate"] = float(d["confirm_rate"] or 0)
            d["pulled_at"] = str(d["pulled_at"] or "")
            denom = int(d.get("confirmed_vulnerable") or 0) + \
                int(d.get("confirmed_fp") or 0)
            d["fpr"] = (int(d.get("confirmed_fp") or 0) / denom) if denom else None
            rows.append(d)
        return total, rows

    total, tasks = _db_query(_do)
    pages = max(1, (total + page_size - 1) // page_size)
    return {"region": region, "tasks": tasks, "total": total,
            "page": page, "page_size": page_size, "pages": pages}


@router.get("/projects")
def list_projects():
    def _do(cur):
        cur.execute("SELECT project_id, name, pulled_at FROM his_project "
                    "ORDER BY name")
        return [{"project_id": r[0], "name": r[1], "pulled_at": str(r[2] or "")}
                for r in cur.fetchall()]
    return {"projects": _db_query(_do)}


@router.get("/cases")
def list_cases(task_id: str = "", project_id: str = "", limit: int = 500):
    sql = ("SELECT case_id, project_id, tenant_id, source_task_id, title, "
           "engine_result, tool_severity, human_confirmation, "
           "false_positive_group, updated_at "
           "FROM his_case WHERE 1=1 ")
    params: list = []
    if task_id:
        sql += "AND source_task_id=%s "
        params.append(task_id)
    if project_id:
        sql += "AND project_id=%s "
        params.append(project_id)
    sql += "ORDER BY updated_at DESC LIMIT %s"
    params.append(max(1, min(int(limit), 2000)))

    def _do(cur):
        cur.execute(sql, params)
        cols = ["case_id", "project_id", "tenant_id", "source_task_id", "title",
                "engine_result", "tool_severity", "human_confirmation",
                "false_positive_group", "updated_at"]
        out = []
        for r in cur.fetchall():
            d = dict(zip(cols, r))
            hc = d.get("human_confirmation")
            if isinstance(hc, str):
                import json
                try:
                    hc = json.loads(hc)
                except Exception:
                    hc = None
            d["human_confirmation"] = hc
            out.append(d)
        return out
    return {"cases": _db_query(_do)}
