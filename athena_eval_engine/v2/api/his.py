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


@router.get("/status")
def get_status():
    return {
        "env_name": current_env_name(),
        "region": resolve_his_region(),
        "credential": his_client.credential_status(),
        "pull": his_sync.get_pull_status(),
        "latest": his_sync.latest_pull_info(),
        "auto_eval": _auto_eval_status(),
    }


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

@router.get("/tasks")
def list_tasks(project_id: str = "", limit: int = 1000):
    region = resolve_his_region()
    sql = ("SELECT project_id, project_name, task_id, name, region, task_type, "
           "display_status, finished_at, vuln_total, unconfirmed_count, "
           "confirmed_vulnerable, confirmed_not_vulnerable, confirmed_fp, "
           "confirm_rate, pulled_at FROM his_task_summary WHERE region=%s ")
    params: list = [region]
    if project_id:
        sql += "AND project_id=%s "
        params.append(project_id)
    sql += "ORDER BY finished_at DESC LIMIT %s"
    params.append(max(1, min(int(limit), 5000)))

    def _do(cur):
        cur.execute(sql, params)
        cols = ["project_id", "project_name", "task_id", "name", "region",
                "task_type", "display_status", "finished_at", "vuln_total",
                "unconfirmed_count", "confirmed_vulnerable",
                "confirmed_not_vulnerable", "confirmed_fp", "confirm_rate",
                "pulled_at"]
        rows = []
        for r in cur.fetchall():
            d = dict(zip(cols, r))
            d["confirm_rate"] = float(d["confirm_rate"] or 0)
            d["pulled_at"] = str(d["pulled_at"] or "")
            rows.append(d)
        return rows
    return {"region": region, "tasks": _db_query(_do)}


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
    sql = ("SELECT case_id, project_id, source_task_id, title, engine_result, "
           "tool_severity, human_confirmation, false_positive_group, updated_at "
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
        cols = ["case_id", "project_id", "source_task_id", "title",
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
