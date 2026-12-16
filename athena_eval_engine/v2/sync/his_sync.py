"""HIS 源全量拉取 — 项目 → 任务（按 region 过滤）→ 漏洞列表 → 快照落库。

- 凭证只从 ``infrastructure.his_client`` 的内存槽读取，不落库、不落日志。
- 按项目整体替换（事务内 DELETE + INSERT）：某个项目失败时保留它上一代数据。
- 只保留最新一代：成功后旧数据被 DELETE；失败项目保留旧数据并在批次里标记。
- 拉取成功后触发 HIS 自动测评（仅本区、仅本次成功项目）。
"""
from __future__ import annotations

import json
import random
import threading
import time
from datetime import datetime, timedelta, timezone

from ..infra.db_utils import db_query as _db_query
from ..infra.database import connect
from ..infra.log_util import log
from ...config_loader import HIS_USER_ID
from ..infra.env_region import resolve_his_region
from ...infrastructure import his_client

_TAG = "HIS_SYNC"

_state_lock = threading.Lock()
_state: dict = {
    "running": False,
    "batch_id": "",
    "region": "",
    "phase": "idle",
    "project_index": 0,
    "project_total": 0,
    "current_project": "",
    "task_total": 0,
    "case_total": 0,
    "failed": [],
    "message": "",
    "started_at": None,
}


def get_pull_status() -> dict:
    with _state_lock:
        return dict(_state)


def _set_state(**kw) -> None:
    with _state_lock:
        _state.update(kw)


def _now() -> str:
    return datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m-%d %H:%M:%S")


def _gen_batch_id(region: str) -> str:
    d = datetime.now(timezone(timedelta(hours=8)))
    return f"HIS-{region}-{d.strftime('%Y%m%d%H%M%S')}-{random.randint(1000, 9999)}"


# ---------------------------------------------------------------------------
# 写库
# ---------------------------------------------------------------------------

def _create_batch(batch_id: str, region: str) -> None:
    def _do(cur):
        cur.execute(
            "INSERT INTO his_pull_batch (batch_id, region, status, started_at) "
            "VALUES (%s, %s, 'running', NOW(3))",
            (batch_id, region))
    _db_query(_do)


def _finish_batch(batch_id: str, status: str, *, project_total: int,
                  project_ok: int, project_failed: int, task_total: int,
                  case_total: int, failed: list[dict], message: str = "",
                  tenant_total: int = 0, tenant_ok: int = 0,
                  tenant_failed: int = 0, detail_total: int = 0,
                  detail_ok: int = 0, detail_failed: int = 0,
                  detail_skipped: int = 0) -> None:
    def _do(cur):
        cur.execute(
            "UPDATE his_pull_batch SET status=%s, finished_at=NOW(3), "
            "tenant_total=%s, tenant_ok=%s, tenant_failed=%s, "
            "project_total=%s, project_ok=%s, project_failed=%s, "
            "task_total=%s, case_total=%s, "
            "detail_total=%s, detail_ok=%s, detail_failed=%s, "
            "detail_skipped=%s, failed_projects=%s, message=%s "
            "WHERE batch_id=%s",
            (status, tenant_total, tenant_ok, tenant_failed, project_total,
             project_ok, project_failed, task_total,
             case_total, detail_total, detail_ok, detail_failed,
             detail_skipped, json.dumps(failed, ensure_ascii=False), message or "",
             batch_id))
    _db_query(_do)


def _replace_project(batch_id: str, project: dict, tasks: list[dict],
                     cases: list[dict], tenant_id: str = "",
                     tenant_name: str = "") -> None:
    """单项目事务内整体替换（旧数据在事务提交前仍可见）。"""
    pid = project["id"]
    pname = str(project.get("name") or "")[:500]
    pupdated = _ts(project.get("updatedTime") or project.get("updated_at"))
    conn = connect(autocommit=False)
    try:
        cur = conn.cursor()
        cur.execute("DELETE FROM his_case WHERE project_id=%s", (pid,))
        cur.execute("DELETE FROM his_task_summary WHERE project_id=%s", (pid,))
        cur.execute("DELETE FROM his_project WHERE project_id=%s", (pid,))
        cur.execute(
            "INSERT INTO his_project "
            "(project_id, name, tenant_id, tenant_name, updated_at, "
            " batch_id, pulled_at) "
            "VALUES (%s, %s, %s, %s, %s, %s, NOW(3))",
            (pid, pname, tenant_id, tenant_name, pupdated, batch_id))
        if tasks:
            cur.executemany(
                "INSERT INTO his_task_summary ("
                " task_id, project_id, project_name, tenant_id, tenant_name, "
                " name, region, task_type, "
                " display_status, created_at, started_at, finished_at, "
                " updated_at, created_by, "
                " source_paths, vuln_total, unconfirmed_count, confirmed_vulnerable, "
                " confirmed_not_vulnerable, confirmed_fp, confirm_rate, "
                " batch_id, pulled_at) "
                "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,NOW(3))",
                [(t["task_id"], pid, pname, tenant_id, tenant_name,
                  t["name"], t["region"], t["task_type"],
                  t["display_status"], t["created_at"], t["started_at"],
                  t["finished_at"], t["updated_at"], t["created_by"],
                  json.dumps(t["source_paths"], ensure_ascii=False),
                  t["vuln_total"],
                  t["unconfirmed_count"], t["confirmed_vulnerable"],
                  t["confirmed_not_vulnerable"], t["confirmed_fp"],
                  t["confirm_rate"], batch_id) for t in tasks])
        if cases:
            cur.executemany(
                "INSERT INTO his_case ("
                " case_id, global_vuln_id, project_id, tenant_id, source_task_id, "
                " title, summary, engine_result, tool_severity, current_stage, "
                " current_status, validation_result, human_confirmation, "
                " false_positive_group, false_positive_reason, updated_at, "
                " batch_id, pulled_at) "
                "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,NOW(3))",
                [(c["case_id"], c["global_vuln_id"], pid, tenant_id,
                  c["source_task_id"],
                  c["title"], c["summary"], c["engine_result"], c["tool_severity"],
                  c["current_stage"], c["current_status"], c["validation_result"],
                  json.dumps(c["human_confirmation"], ensure_ascii=False)
                  if c["human_confirmation"] is not None else None,
                  c["false_positive_group"], c["false_positive_reason"],
                  c["updated_at"], batch_id) for c in cases])
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _ts(value) -> str:
    """ISO 时间 → 'YYYY-MM-DD HH:MM:SS'（与现有字符串比较口径一致）。"""
    text = str(value or "").strip().replace("T", " ")
    return text[:19]


def _source_paths(task: dict) -> list[str]:
    """HIS 任务 inputs 里登记的源码/软件目录（绝对路径或项目相对路径）。"""
    out: list[str] = []
    for item in task.get("inputs") or []:
        if not isinstance(item, dict):
            continue
        if str(item.get("inputType") or item.get("input_type") or "").lower() \
                not in ("code", "software"):
            continue
        path = (item.get("targetPath") or item.get("repoPath")
                or item.get("resolvedPath") or item.get("target_path") or "")
        if path and path not in out:
            out.append(str(path))
    return out


def _task_row(task: dict, project_name: str, region: str,
              stats: dict) -> dict:
    return {
        "task_id": task.get("id") or task.get("taskId") or "",
        "name": str(task.get("name") or "")[:500],
        "region": region,
        "task_type": task.get("taskType") or task.get("task_type") or "",
        "display_status": task.get("displayStatus") or task.get("display_status") or "",
        "created_at": _ts(task.get("createdTime") or task.get("created_at")),
        "started_at": _ts(task.get("startedAt") or task.get("started_at")),
        "finished_at": _ts(task.get("finishedAt") or task.get("finished_at")),
        "updated_at": _ts(task.get("updatedTime") or task.get("updated_at")),
        "created_by": str(task.get("createdByStr") or task.get("created_by") or ""),
        "source_paths": _source_paths(task),
        **stats,
    }


def _is_baseline_case(c: dict) -> bool:
    label = his_client.human_label(c)
    if label not in ("VULNERABLE", "NON_VULNERABLE"):
        return False
    return his_client.false_positive_group(c) != "non_fp"


def _detail_row(c: dict, detail: dict, pid: str, tenant_id: str,
                batch_id: str) -> tuple:
    hc = (detail.get("humanConfirmation")
          or c.get("humanConfirmation") or c.get("human_confirmation") or {})
    merged = dict(c)
    merged.update(detail or {})
    if hc:
        merged["humanConfirmation"] = hc
    label = his_client.human_label(merged)
    expected = "VULNERABLE" if label == "VULNERABLE" else "NON_VULNERABLE"
    bm = his_client.case_to_benchmark(merged, expected)
    return (
        c.get("id") or "",
        pid,
        tenant_id,
        c.get("sourceTaskId") or c.get("source_task_id") or "",
        bm.get("description") or "",
        (bm.get("locator") or "")[:2000],
        (bm.get("source_file") or "")[:1000],
        (bm.get("source_function") or "")[:250],
        (bm.get("source_line") or "")[:32],
        json.dumps(hc, ensure_ascii=False) if hc else None,
        json.dumps(detail or {}, ensure_ascii=False),
        (bm.get("updated_at") or "")[:32],
        batch_id,
    )


def _upsert_details(rows: list[tuple]) -> None:
    if not rows:
        return
    conn = connect(autocommit=False)
    try:
        cur = conn.cursor()
        cur.executemany(
            "INSERT INTO his_case_detail ("
            " case_id, project_id, tenant_id, source_task_id, description, "
            " locator, source_file, source_function, source_line, "
            " human_confirmation, detail_json, updated_at, batch_id, pulled_at) "
            "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,NOW(3)) "
            "ON DUPLICATE KEY UPDATE "
            " project_id=VALUES(project_id), tenant_id=VALUES(tenant_id), "
            " source_task_id=VALUES(source_task_id), "
            " description=VALUES(description), locator=VALUES(locator), "
            " source_file=VALUES(source_file), "
            " source_function=VALUES(source_function), "
            " source_line=VALUES(source_line), "
            " human_confirmation=VALUES(human_confirmation), "
            " detail_json=VALUES(detail_json), updated_at=VALUES(updated_at), "
            " batch_id=VALUES(batch_id), pulled_at=NOW(3)",
            rows)
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _existing_detail_ts(case_ids: list[str]) -> dict[str, str]:
    """已存详情的 updatedTime，用于增量判断。"""
    ids = [c for c in case_ids if c]
    if not ids:
        return {}
    ph = ",".join(["%s"] * len(ids))

    def _do(cur):
        cur.execute(
            "SELECT case_id, updated_at FROM his_case_detail "
            f"WHERE case_id IN ({ph})", tuple(ids))
        return {str(r[0]): str(r[1] or "") for r in cur.fetchall()}

    try:
        return _db_query(_do) or {}
    except Exception:
        return {}


def _case_change_ts(c: dict) -> str:
    hc = c.get("humanConfirmation") or c.get("human_confirmation") or {}
    return max(_ts(c.get("updatedTime") or c.get("updated_at")),
               _ts(hc.get("confirmedAt") or hc.get("confirmed_at")))


def _case_row(c: dict) -> dict:
    hc = c.get("humanConfirmation") or c.get("human_confirmation")
    return {
        "case_id": c.get("id") or "",
        "global_vuln_id": c.get("globalVulnId") or c.get("global_vuln_id") or "",
        "source_task_id": c.get("sourceTaskId") or c.get("source_task_id") or "",
        "title": str(c.get("title") or "")[:1000],
        "summary": c.get("summary") or "",
        "engine_result": c.get("engineResult") or c.get("engine_result") or "",
        "tool_severity": c.get("toolSeverity") or c.get("tool_severity") or "",
        "current_stage": c.get("currentStage") or c.get("current_stage") or "",
        "current_status": c.get("currentStatus") or c.get("current_status") or "",
        "validation_result": c.get("validationResult") or c.get("validation_result") or "",
        "human_confirmation": hc,
        "false_positive_group": c.get("falsePositiveGroup")
                                or c.get("false_positive_group") or "",
        "false_positive_reason": str(c.get("falsePositiveReason")
                                     or c.get("false_positive_reason") or "")[:250],
        "updated_at": _ts(c.get("updatedTime") or c.get("updated_at")),
    }


# ---------------------------------------------------------------------------
# 全量拉取
# ---------------------------------------------------------------------------

def _resume_batch_id(region: str) -> str:
    """最近 2 小时内失败的批次：用于跳过已成功写入的项目。"""
    def _do(cur):
        cur.execute(
            "SELECT batch_id FROM his_pull_batch "
            "WHERE region=%s AND status IN ('failed','partial') "
            "AND started_at >= NOW(3) - INTERVAL 2 HOUR "
            "ORDER BY started_at DESC LIMIT 1", (region,))
        row = cur.fetchone()
        return row[0] if row else ""
    try:
        return _db_query(_do) or ""
    except Exception:
        return ""


def _resumed_project_ids(batch_id: str) -> set[str]:
    if not batch_id:
        return set()

    def _do(cur):
        cur.execute("SELECT project_id FROM his_project WHERE batch_id=%s",
                    (batch_id,))
        return {str(r[0]) for r in cur.fetchall()}

    try:
        return _db_query(_do) or set()
    except Exception:
        return set()


def _mark_resumed(batch_id: str, project_ids: set[str]) -> None:
    """把续拉跳过的项目挂到当前批次，保证多次续拉仍能识别。"""
    ids = [p for p in project_ids if p]
    if not ids:
        return
    for i in range(0, len(ids), 500):
        chunk = ids[i:i + 500]
        ph = ",".join(["%s"] * len(chunk))

        def _do(cur, _ph=ph, _chunk=chunk):
            cur.execute("UPDATE his_project SET batch_id=%s "
                        f"WHERE project_id IN ({_ph})",
                        [batch_id] + _chunk)
        try:
            _db_query(_do)
        except Exception as e:
            log(_TAG, f"标记续拉项目失败: {e}")


def run_full_pull() -> dict:
    """同步执行一次全量拉取。由 API 在后台线程调用。"""
    region = resolve_his_region()
    if not region:
        raise RuntimeError(
            "未识别本环境区域：请在 System 页把「环境标识」填为 绿区环境/黄区环境，"
            "或显式配置 EVAL_HIS_REGION=green|yellow")
    if not his_client.has_credential():
        raise his_client.HisNotConfigured("HIS Cookie 未配置，请到 System 页面填写")

    with _state_lock:
        if _state["running"]:
            return {"status": "running"}
        _state.update({
            "running": True, "phase": "projects", "project_index": 0,
            "project_total": 0, "current_project": "", "task_total": 0,
            "case_total": 0, "failed": [], "message": "",
            "started_at": _now(), "region": region,
            "tenant_index": 0, "tenant_total": 0, "current_tenant": "",
            "detail_total": 0, "detail_ok": 0, "detail_failed": 0,
            "detail_skipped": 0,
        })

    batch_id = _gen_batch_id(region)
    _set_state(batch_id=batch_id)
    _create_batch(batch_id, region)
    failed: list[dict] = []
    ok_projects: list[str] = []
    task_total = case_total = 0
    detail_total = detail_ok = detail_failed = detail_skipped = 0
    projects: list[dict] = []
    by_tenant: dict[str, list[dict]] = {}
    tenant_ok = tenant_failed = 0
    resumed_ids: set[str] = set()
    resume_batch = _resume_batch_id(region)
    if resume_batch:
        resumed_ids = _resumed_project_ids(resume_batch)
        if resumed_ids:
            _mark_resumed(batch_id, resumed_ids)
            log(_TAG, f"[{batch_id}] 续拉 {resume_batch}: 跳过已完成的 "
                      f"{len(resumed_ids)} 个项目")

    try:
        # 1) 当前用户 + 租户列表
        user_id = HIS_USER_ID
        try:
            user = his_client.get_current_user()
            user_id = str(user.get("id") or user_id or "")
        except Exception as e:
            log(_TAG, f"[{batch_id}] 读取当前用户失败: {e}")
        tenant_names: dict[str, str] = {}
        if user_id:
            try:
                for t in his_client.list_tenants(user_id):
                    tid = str(t.get("tid") or "")
                    if tid:
                        tenant_names[tid] = str(t.get("name") or tid)
                log(_TAG, f"[{batch_id}] 租户 {len(tenant_names)} 个")
            except Exception as e:
                log(_TAG, f"[{batch_id}] 读取租户列表失败: {e}")

        # 2) 跨租户全部项目
        projects = his_client.list_all_projects()
        by_tenant = {}
        for p in projects:
            tid = str(p.get("sepTenantId") or p.get("tenantId") or "")
            by_tenant.setdefault(tid, []).append(p)
        _set_state(project_total=len(projects), tenant_total=len(by_tenant),
                   phase="tasks",
                   message=f"项目 {len(projects)} 个 / 租户 {len(by_tenant)} 个")
        log(_TAG, f"[{batch_id}] 项目 {len(projects)} 个, 租户 {len(by_tenant)} 个, "
                  f"region={region}")

        # 3) 逐租户切换并拉取（续拉时跳过本批次已完成的项目）
        for ti, (tid, projs) in enumerate(sorted(by_tenant.items()), 1):
            tname = tenant_names.get(tid, tid or "未知租户")
            _set_state(tenant_index=ti, current_tenant=tname, phase="switch")
            remaining = [p for p in projs if str(p.get("id") or "") not in resumed_ids]
            for p in projs:
                pid0 = str(p.get("id") or "")
                if pid0 in resumed_ids and pid0 not in ok_projects:
                    ok_projects.append(pid0)
            if not remaining:
                tenant_ok += 1
                continue
            try:
                with his_client.tenant_scope(tid):
                    for project in remaining:
                        pid = project["id"]
                        _set_state(current_project=project.get("name") or pid,
                                   phase="tasks")
                        try:
                            tasks = his_client.list_tasks(pid)
                            local_tasks = [t for t in tasks
                                           if his_client.task_region(t) == region]
                            task_ids = {t.get("id") for t in local_tasks
                                        if t.get("id")}

                            _set_state(phase="cases")
                            all_cases = his_client.list_cases(pid)
                            local_cases = [c for c in all_cases
                                           if (c.get("sourceTaskId")
                                               or c.get("source_task_id"))
                                           in task_ids]

                            by_task: dict[str, list[dict]] = {x: [] for x in task_ids}
                            for c in local_cases:
                                by_task.setdefault(
                                    c.get("sourceTaskId")
                                    or c.get("source_task_id"), []).append(c)

                            task_rows = [
                                _task_row(t, project.get("name") or "", region,
                                          his_client.summarize_task_cases(
                                              by_task.get(t.get("id") or "", [])))
                                for t in local_tasks]
                            case_rows = [_case_row(c) for c in local_cases]

                            # 基线 case 详情前移到拉取阶段，测评离线读取
                            baseline = [c for c in local_cases
                                        if _is_baseline_case(c)]
                            existing_ts = _existing_detail_ts(
                                [c.get("id") or "" for c in baseline])
                            pending: list[tuple] = []
                            for c in baseline:
                                cid = c.get("id") or ""
                                if not cid:
                                    continue
                                new_ts = _case_change_ts(c)
                                old_ts = existing_ts.get(cid, "")
                                if old_ts and new_ts and old_ts >= new_ts:
                                    detail_skipped += 1
                                    continue
                                try:
                                    detail = his_client.get_case_detail(cid)
                                except his_client.HisAuthExpired:
                                    raise
                                except his_client.HisError as pe:
                                    detail_failed += 1
                                    log(_TAG, f"[{batch_id}] 详情失败 {cid}: {pe}")
                                    continue
                                pending.append(
                                    _detail_row(c, detail or {}, pid, tid, batch_id))
                                if len(pending) >= 20:
                                    _upsert_details(pending)
                                    detail_ok += len(pending)
                                    pending = []
                            if pending:
                                _upsert_details(pending)
                                detail_ok += len(pending)
                            detail_total += len(baseline)
                            _set_state(detail_total=detail_total,
                                       detail_ok=detail_ok,
                                       detail_failed=detail_failed,
                                       detail_skipped=detail_skipped)

                            _replace_project(batch_id, project, task_rows, case_rows,
                                             tenant_id=tid, tenant_name=tname)
                            ok_projects.append(pid)
                            task_total += len(task_rows)
                            case_total += len(case_rows)
                            _set_state(task_total=task_total, case_total=case_total,
                                       project_index=len(ok_projects) + len(failed),
                                       phase="tasks")
                            log(_TAG, f"[{batch_id}] [{tname}] {pid} 完成: "
                                      f"tasks={len(task_rows)} cases={len(case_rows)}")
                        except his_client.HisAuthExpired:
                            raise
                        except Exception as e:
                            msg = his_client.redact_secrets(str(e))
                            failed.append({
                                "project_id": pid,
                                "project_name": project.get("name") or "",
                                "tenant_id": tid, "tenant_name": tname,
                                "error": msg[:300],
                            })
                            _set_state(failed=list(failed))
                            log(_TAG, f"[{batch_id}] {pid} 失败（保留上一代数据）: {msg}")
                tenant_ok += 1
            except his_client.HisAuthExpired:
                raise
            except Exception as e:
                tenant_failed += 1
                msg = his_client.redact_secrets(str(e))
                known = set(ok_projects) | {f.get("project_id") for f in failed}
                for p in projs:
                    pid = p.get("id") or ""
                    if pid in known:
                        continue
                    failed.append({
                        "project_id": pid,
                        "project_name": p.get("name") or "",
                        "tenant_id": tid, "tenant_name": tname,
                        "error": f"租户切换/拉取失败: {msg[:250]}",
                    })
                _set_state(failed=list(failed))
                log(_TAG, f"[{batch_id}] 租户 {tid} 异常: {msg}")

        status = ("success" if ok_projects and not failed
                  else ("partial" if ok_projects else "failed"))
        msg_parts = []
        if resumed_ids:
            msg_parts.append(f"续拉跳过 {len(resumed_ids)} 个已完成项目")
        if failed:
            msg_parts.append(f"{len(failed)} 个项目失败，已保留上一代数据")
        msg = "；".join(msg_parts)
        _finish_batch(batch_id, status, project_total=len(projects),
                      project_ok=len(ok_projects), project_failed=len(failed),
                      task_total=task_total, case_total=case_total,
                      failed=failed, message=msg,
                      tenant_total=len(by_tenant), tenant_ok=tenant_ok,
                      tenant_failed=tenant_failed,
                      detail_total=detail_total, detail_ok=detail_ok,
                      detail_failed=detail_failed,
                      detail_skipped=detail_skipped)
        _set_state(phase="done", running=False, message=msg or "完成")

        if ok_projects:
            try:
                from .his_auto_eval import run_after_pull
                run_after_pull(batch_id, ok_projects)
            except Exception as e:
                log(_TAG, f"[{batch_id}] 触发自动测评失败: {e}")

        return {"status": status, "batch_id": batch_id, "projects": len(projects),
                "project_ok": len(ok_projects), "project_failed": len(failed),
                "tenants": len(by_tenant), "tenant_ok": tenant_ok,
                "tenant_failed": tenant_failed, "resumed": len(resumed_ids),
                "tasks": task_total, "cases": case_total,
                "details": detail_ok, "detail_failed": detail_failed,
                "detail_skipped": detail_skipped, "failed": failed}

    except his_client.HisAuthExpired as e:
        status = "partial" if ok_projects else "failed"
        detail = his_client.redact_secrets(str(e))[:300]
        msg = (f"已拉取 {len(ok_projects)}/{len(projects)} 个项目；{detail}；"
               f"更新 Cookie 后再次拉取将自动续拉")
        _finish_batch(batch_id, status, project_total=len(projects),
                      project_ok=len(ok_projects), project_failed=len(failed),
                      task_total=task_total, case_total=case_total,
                      failed=failed, message=msg,
                      tenant_total=len(by_tenant), tenant_ok=tenant_ok,
                      tenant_failed=tenant_failed,
                      detail_total=detail_total, detail_ok=detail_ok,
                      detail_failed=detail_failed,
                      detail_skipped=detail_skipped)
        _set_state(phase="auth_expired", running=False, message=msg)
        raise
    except Exception as e:
        msg = his_client.redact_secrets(str(e))
        status = "partial" if ok_projects else "failed"
        _finish_batch(batch_id, status, project_total=len(projects),
                      project_ok=len(ok_projects), project_failed=len(failed),
                      task_total=task_total, case_total=case_total,
                      failed=failed, message=msg[:500],
                      tenant_total=len(by_tenant), tenant_ok=tenant_ok,
                      tenant_failed=tenant_failed,
                      detail_total=detail_total, detail_ok=detail_ok,
                      detail_failed=detail_failed,
                      detail_skipped=detail_skipped)
        _set_state(phase="failed", running=False, message=msg[:300])
        raise
    finally:
        # 任何异常路径都不能让页面永久停留在「拉取中」
        _set_state(running=False)


def latest_pull_info() -> dict:
    """最近一次拉取批次 + 当前凭证/进度状态（供页面展示）。"""
    def _do(cur):
        cur.execute(
            "SELECT batch_id, region, status, started_at, finished_at, "
            "tenant_total, tenant_ok, tenant_failed, "
            "project_total, project_ok, project_failed, task_total, case_total, "
            "detail_total, detail_ok, detail_failed, detail_skipped, "
            "failed_projects, message FROM his_pull_batch "
            "ORDER BY started_at DESC LIMIT 1")
        row = cur.fetchone()
        if not row:
            return {}
        cols = ["batch_id", "region", "status", "started_at", "finished_at",
                "tenant_total", "tenant_ok", "tenant_failed",
                "project_total", "project_ok", "project_failed", "task_total",
                "case_total", "detail_total", "detail_ok", "detail_failed",
                "detail_skipped", "failed_projects", "message"]
        d = dict(zip(cols, row))
        for k in ("started_at", "finished_at"):
            if d.get(k) is not None:
                d[k] = str(d[k])
        try:
            d["failed_projects"] = json.loads(d["failed_projects"] or "[]")
        except Exception:
            d["failed_projects"] = []
        return d
    try:
        return _db_query(_do) or {}
    except Exception as e:
        log(_TAG, f"读取最近拉取批次失败: {e}")
        return {}
