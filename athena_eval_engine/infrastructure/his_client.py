"""HIS 源客户端（icsl.huawei.com/chimerasite）。

HIS 没有机机 API，只能用浏览器会话 Cookie + CSRF Token 访问。凭证**只保存在
进程内存**，不写数据库、不写日志、不回显给前端。401/403 或返回 HTML 权限页时
立即清空内存凭证并抛 ``HisAuthExpired``，由页面提示重新填写。

接口形态（与平台源不同）：
- 项目：GET  /api/project?page=1&pageSize=1000&enablePage=false
- 任务：POST /api/task/taskList/{pageSize}/{page}  body={"projectId": ...}
- 漏洞列表：POST /api/vuln/cases/{pageSize}/{page}  body={"projectId": ...}
- 漏洞详情：GET  /api/vuln/cases/{caseId}
"""
from __future__ import annotations

import json
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

from ..config_loader import HIS_API_URL, HIS_PAGE_SIZE
from .log_util import log

_TAG = "HIS"

_AUTH_HTML_MARKERS = ("没有权限", "no login", "login", "DOCTYPE html")
_SECRET_HEADER_RE = re.compile(
    r"(?i)(cookie|x-csrf-token|x-auth-token|iam-csrf-token)\s*[:=]\s*\S+")


class HisError(Exception):
    """HIS 调用失败（网络/协议）。"""


class HisAuthExpired(HisError):
    """Cookie/CSRF 失效，需要用户在 System 页重新填写。"""


class HisNotConfigured(HisAuthExpired):
    """尚未配置凭证。"""


@dataclass
class _Credential:
    cookie: str
    csrf: str
    updated_at: float
    last_ok_at: float | None = None


_cred: _Credential | None = None
_cred_lock = threading.Lock()


def redact_secrets(text: str) -> str:
    """日志/异常脱敏：抹掉 Cookie 与 CSRF/Auth 头。"""
    if not text:
        return text
    return _SECRET_HEADER_RE.sub(r"\1=***", str(text))


def set_credential(cookie: str, csrf: str) -> dict:
    """保存凭证到进程内存（仅当前进程有效）。"""
    raw = (cookie or "").strip()
    if raw.lower().startswith("cookie:"):
        raw = raw.split(":", 1)[1].strip()
    token = (csrf or "").strip()
    if not raw:
        raise ValueError("Cookie 不能为空")
    if not token:
        raise ValueError("X-CSRF-Token 不能为空")
    global _cred
    with _cred_lock:
        _cred = _Credential(cookie=raw, csrf=token, updated_at=time.time())
    log(_TAG, "凭证已配置（内存态）")
    return credential_status()


def clear_credential(reason: str = "") -> None:
    """清除内存凭证。"""
    global _cred
    with _cred_lock:
        _cred = None
    log(_TAG, f"凭证已清除{(': ' + reason) if reason else ''}")


def has_credential() -> bool:
    with _cred_lock:
        return _cred is not None


def credential_status() -> dict:
    """返回凭证状态，绝不返回 Cookie 本身。"""
    with _cred_lock:
        c = _cred
    if not c:
        return {"configured": False, "updated_at": None, "last_ok_at": None}
    return {
        "configured": True,
        "updated_at": _iso(c.updated_at),
        "last_ok_at": _iso(c.last_ok_at) if c.last_ok_at else None,
    }


def _iso(ts: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))


def _snapshot_cred() -> _Credential:
    with _cred_lock:
        c = _cred
    if not c:
        raise HisNotConfigured("HIS Cookie 未配置，请到 System 页面填写")
    return c


def _mark_ok() -> None:
    global _cred
    with _cred_lock:
        if _cred is not None:
            _cred.last_ok_at = time.time()


def _is_auth_failure(status: int, content_type: str, body: str) -> bool:
    if status in (401, 403):
        return True
    ct = (content_type or "").lower()
    if "text/html" in ct:
        return True
    head = (body or "")[:400].lstrip().lower()
    if head.startswith("<!doctype") or head.startswith("<html"):
        return True
    return any(m in (body or "")[:2000] for m in _AUTH_HTML_MARKERS)


def _request(method: str, path: str, *, json_body: dict | None = None,
             params: dict | None = None, retries: int = 3,
             retry_delay: float = 2.0, timeout: float = 60) -> dict:
    """带 Cookie/CSRF 的请求。401/403/HTML 权限页 → HisAuthExpired（不重试）。"""
    url = HIS_API_URL + path
    if params:
        url = f"{url}?{urllib.parse.urlencode(params, doseq=True)}"
    data = json.dumps(json_body).encode("utf-8") if json_body is not None else None
    last_err: Exception | None = None

    for attempt in range(retries):
        cred = _snapshot_cred()
        headers = {
            "Accept": "application/json, text/plain, */*",
            "Content-Type": "application/json",
            "Referer": "https://icsl.huawei.com/chimera/",
            "Origin": "https://icsl.huawei.com",
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                          "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36",
            "X-CSRF-Token": cred.csrf,
            "Cookie": cred.cookie,
        }
        try:
            req = urllib.request.Request(url, data=data, headers=headers, method=method)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", "replace")
                status = getattr(resp, "status", 200)
                ctype = resp.headers.get("Content-Type", "")
            if _is_auth_failure(status, ctype, raw):
                clear_credential("HIS 返回未登录/无权限")
                raise HisAuthExpired("HIS Cookie 已失效，请到 System 页面更新后重试")
            try:
                payload = json.loads(raw)
            except json.JSONDecodeError as e:
                last_err = e
                log(_TAG, f"响应非 JSON 重试 {attempt+1}/{retries}: {method} {path}")
                if attempt + 1 < retries:
                    time.sleep(retry_delay)
                    continue
                raise HisError(f"HIS 响应非 JSON: {method} {path}") from e
            if not isinstance(payload, dict):
                raise HisError(f"HIS 响应格式异常: {method} {path}")
            if payload.get("status") in (401, 403):
                clear_credential("HIS 返回未登录/无权限")
                raise HisAuthExpired("HIS Cookie 已失效，请到 System 页面更新后重试")
            _mark_ok()
            return payload
        except urllib.error.HTTPError as e:
            body = ""
            try:
                body = e.read().decode("utf-8", "replace")
            except Exception:
                pass
            if _is_auth_failure(e.code, e.headers.get("Content-Type", ""), body):
                clear_credential(f"HIS HTTP {e.code}")
                raise HisAuthExpired("HIS Cookie 已失效，请到 System 页面更新后重试") from e
            last_err = e
            log(_TAG, f"HTTP {e.code} 重试 {attempt+1}/{retries}: {method} {path}")
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            last_err = e
            log(_TAG, f"网络错误重试 {attempt+1}/{retries}: {method} {path} → "
                      f"{redact_secrets(str(e))}")
        if attempt + 1 < retries:
            time.sleep(retry_delay * (attempt + 1))

    raise HisError(f"HIS 请求失败: {method} {path} → "
                   f"{redact_secrets(str(last_err))}")


# ---------------------------------------------------------------------------
# 读取接口
# ---------------------------------------------------------------------------

def list_projects() -> list[dict]:
    """全部项目（enablePage=false 只返回 id/name）。"""
    d = _request("GET", "/project", params={
        "page": 1, "pageSize": 1000, "enablePage": "false"}, timeout=60)
    obj = d.get("obj") or {}
    projects = obj.get("projects") or d.get("projects") or []
    return [{"id": p.get("id") or "", "name": p.get("name") or ""}
            for p in projects if p.get("id")]


def list_tasks(project_id: str, page_size: int | None = None) -> list[dict]:
    """项目下全部任务详情（POST taskList；自动翻页）。"""
    size = page_size or HIS_PAGE_SIZE
    page = 1
    out: list[dict] = []
    while True:
        d = _request(
            "POST", f"/task/taskList/{size}/{page}",
            json_body={"projectId": project_id,
                       "sortField": "created_time", "sortDirection": "desc"},
            timeout=90)
        rows = d.get("result") or []
        out.extend(r for r in rows if isinstance(r, dict))
        page_vo = d.get("pageVO") or {}
        total_pages = int(page_vo.get("totalPages") or 1)
        if not rows or page >= total_pages:
            break
        page += 1
    return out


def list_task_names(project_id: str) -> list[dict]:
    """轻量任务名列表（含 deleted；调用方需自行过滤）。"""
    d = _request("GET", f"/task/{project_id}/taskNameList", timeout=60)
    return d.get("list") or []


def list_cases(project_id: str, page_size: int | None = None) -> list[dict]:
    """项目下全部漏洞 case 列表（POST vuln/cases；自动翻页）。"""
    size = page_size or HIS_PAGE_SIZE
    page = 1
    out: list[dict] = []
    while True:
        d = _request(
            "POST", f"/vuln/cases/{size}/{page}",
            json_body={"projectId": project_id}, timeout=120)
        rows = d.get("result") or []
        out.extend(r for r in rows if isinstance(r, dict))
        page_vo = d.get("pageVO") or {}
        total_pages = int(page_vo.get("totalPages") or 1)
        if not rows or page >= total_pages:
            break
        page += 1
    return out


def get_case_detail(case_id: str) -> dict:
    """单个漏洞详情（targetMeta/displayMeta/confirmRecords）。"""
    d = _request("GET", f"/vuln/cases/{urllib.parse.quote(case_id, safe='')}",
                 timeout=45)
    return d.get("obj") or d


# ---------------------------------------------------------------------------
# 归一
# ---------------------------------------------------------------------------

def task_region(task: dict) -> str:
    return str(task.get("region") or "").strip().lower()


def _hc(case: dict) -> dict:
    return case.get("humanConfirmation") or case.get("human_confirmation") or {}


def human_label(case: dict) -> str | None:
    """人工确认结论 → VULNERABLE / NON_VULNERABLE / None（未确认）。"""
    result = str(_hc(case).get("result") or "").strip().lower()
    if result == "vulnerable":
        return "VULNERABLE"
    if result == "not_vulnerable":
        return "NON_VULNERABLE"
    return None


def false_positive_group(case: dict) -> str:
    return str(case.get("falsePositiveGroup")
               or case.get("false_positive_group") or "").strip()


def parse_locator(locator: str) -> tuple[str, str, str]:
    """解析 HIS locator，返回 (file, function, line)。

    支持 ``path:line#func``（HIS 新格式）以及 ``path:func:line`` / ``path:line``。
    """
    if not locator:
        return "", "", ""
    text = str(locator).strip()
    func = ""
    if "#" in text:
        text, func = text.rsplit("#", 1)
        func = func.strip()
    parts = text.rsplit(":", 2)
    if len(parts) == 1:
        return parts[0], func, ""
    if func:
        # path:line#func
        return parts[0], func, parts[1] if parts[1].isdigit() else ""
    if len(parts) == 2:
        if parts[1].isdigit():
            return parts[0], "", parts[1]
        return parts[0], parts[1], ""
    return parts[0], parts[1], parts[2] if parts[2].isdigit() else ""


def _description(case: dict) -> str:
    parts: list[str] = []
    for v in (case.get("title"), case.get("summary")):
        if v:
            parts.append(str(v))
    hc = _hc(case)
    if hc.get("summary"):
        parts.append(f"人工确认：{hc['summary']}")
    return "\n\n".join(parts)


def case_to_benchmark(case: dict, expected_label: str) -> dict:
    """HIS case（列表 + 详情合并后）→ 现有基线结构。"""
    target = case.get("targetMeta") or case.get("target_meta") or {}
    locator = str(target.get("locator") or "")
    src_file, src_func, src_line = parse_locator(locator)
    source_meta = case.get("sourceMeta") or case.get("source_meta") or {}
    hc = _hc(case)
    display = case.get("displayMeta") or case.get("display_meta") or {}
    raw = (display.get("raw_report") or {}).get("markdown") if isinstance(display, dict) else ""
    return {
        "case_id": case.get("id") or "",
        "vuln_title": case.get("title") or "",
        "vuln_type": (source_meta.get("category") or source_meta.get("rule_name")
                      or source_meta.get("rule_id") or ""),
        "description": raw or _description(case),
        "expected_label": expected_label,
        "source_file": src_file,
        "source_function": src_func,
        "source_line": src_line,
        "locator": locator,
        "false_positive_group": false_positive_group(case),
        "false_positive_reason": str(case.get("falsePositiveReason")
                                     or case.get("false_positive_reason") or ""),
        "human_confirmation_summary": hc.get("summary") or "",
        "human_confirmation_operator": hc.get("operator") or "",
        "human_confirmation_confirmed_at": hc.get("confirmedAt")
                                           or hc.get("confirmed_at") or "",
        "updated_at": case.get("updatedTime") or case.get("updated_at") or "",
        "source_task_id": case.get("sourceTaskId") or case.get("source_task_id") or "",
    }


def summarize_task_cases(cases: list[dict]) -> dict:
    """按现有口径汇总任务级漏洞统计。"""
    total = len(cases)
    confirmed_vuln = 0
    confirmed_fp = 0
    confirmed_nonvuln = 0
    unconfirmed = 0
    for c in cases:
        label = human_label(c)
        if label == "VULNERABLE":
            confirmed_vuln += 1
        elif label == "NON_VULNERABLE":
            fpg = false_positive_group(c)
            if fpg == "confirmed_fp":
                confirmed_fp += 1
            elif fpg == "non_fp":
                confirmed_nonvuln += 1
            else:
                confirmed_nonvuln += 1
        else:
            unconfirmed += 1
    confirmed = confirmed_vuln + confirmed_fp + confirmed_nonvuln
    return {
        "vuln_total": total,
        "unconfirmed_count": unconfirmed,
        "confirmed_vulnerable": confirmed_vuln,
        "confirmed_not_vulnerable": confirmed_nonvuln,
        "confirmed_fp": confirmed_fp,
        "confirm_rate": (confirmed / total) if total else 0.0,
    }
