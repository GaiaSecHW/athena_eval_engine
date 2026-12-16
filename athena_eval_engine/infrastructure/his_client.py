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
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

from ..config_loader import HIS_API_URL, HIS_PAGE_SIZE
from .log_util import log

_TAG = "HIS"

# 连接策略：优先 HTTP（容器信任库常缺企业 CA）；HTTP 不可达时回退 HTTPS 且
# 关闭证书校验。选择结果缓存在进程内，网络异常时重新探测。
_HIS_URL = urllib.parse.urlsplit(HIS_API_URL)
_HIS_NETLOC = _HIS_URL.netloc
_HIS_PATH = (_HIS_URL.path or "").rstrip("/")
_HTTP_BASE = f"http://{_HIS_NETLOC}{_HIS_PATH}"
_HTTPS_BASE = f"https://{_HIS_NETLOC}{_HIS_PATH}"

_endpoint_lock = threading.Lock()
_endpoint: dict | None = None  # {"base": str, "verify": bool}

_AUTH_HTML_MARKERS = ("没有权限", "no login", "login", "DOCTYPE html")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """探测 HTTP 时禁止自动跟随，便于识别 301→HTTPS。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _probe_http() -> bool:
    """HTTP 是否可用：能拿到任意 HTTP 响应即视为可用；重定向到 HTTPS 视为不可用。"""
    url = f"{_HTTP_BASE}/project?page=1&pageSize=1&enablePage=false"
    req = urllib.request.Request(url, headers={
        "Accept": "application/json, text/plain, */*",
        "User-Agent": "Athena-Eval-HIS-Probe",
    }, method="GET")
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(req, timeout=8) as resp:
            loc = resp.headers.get("Location", "")
            if resp.status in (301, 302, 303, 307, 308) \
                    and loc.lower().startswith("https://"):
                return False
            return True
    except urllib.error.HTTPError as e:
        # 任何 3xx（含重定向到登录页/HTTPS）都视为 HTTP 不可用；
        # 401/403 说明 API 可达（只是没登录）；其余 4xx/5xx 不作为可用依据。
        return e.code in (200, 204, 400, 401, 403, 405, 415)
    except (urllib.error.URLError, TimeoutError, OSError):
        return False


def _resolve_endpoint() -> dict:
    global _endpoint
    with _endpoint_lock:
        if _endpoint is not None:
            return _endpoint
        if _probe_http():
            _endpoint = {"base": _HTTP_BASE, "verify": True}
            log(_TAG, "连接方式：HTTP（Cookie 明文，仅内网）")
        else:
            _endpoint = {"base": _HTTPS_BASE, "verify": False}
            log(_TAG, "⚠ HTTP 不可用，回退 HTTPS 且关闭证书校验")
        return _endpoint


def _reset_endpoint() -> None:
    global _endpoint
    with _endpoint_lock:
        _endpoint = None
_SECRET_HEADER_RE = re.compile(
    r"(?i)(cookie|x-csrf-token|x-auth-token|iam-csrf-token)\s*[:=]\s*\S+")


class HisError(Exception):
    """HIS 调用失败（网络/协议）。"""


class HisAuthExpired(HisError):
    """Cookie/CSRF 失效，需要用户在 System 页重新填写。"""


class HisPermissionDenied(HisError):
    """已登录，但当前账号对该项目/租户没有权限（不应清空凭证）。"""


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


def _set_csrf(token: str) -> None:
    """服务端可能在响应头轮换 x-csrf-token，必须跟随。"""
    token = (token or "").strip()
    if not token:
        return
    global _cred
    with _cred_lock:
        if _cred is not None and _cred.csrf != token:
            _cred.csrf = token


def _cookie_dict(raw: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in str(raw or "").split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            k = k.strip()
            if k:
                out[k] = v.strip()
    return out


def _cookie_str(d: dict[str, str]) -> str:
    return "; ".join(f"{k}={v}" for k, v in d.items() if v != "")


def _apply_set_cookie(headers) -> None:
    """跟随服务端 Set-Cookie（租户切换/会话轮换会更新 SESSION）。"""
    if headers is None:
        return
    try:
        values = headers.get_all("Set-Cookie") or []
    except Exception:
        values = []
    if not values:
        return
    global _cred
    with _cred_lock:
        if _cred is None:
            return
        d = _cookie_dict(_cred.cookie)
        old_session = d.get("SESSION", "")
        changed = False
        for sc in values:
            first = sc.split(";", 1)[0]
            if "=" not in first:
                continue
            k, v = first.split("=", 1)
            k, v = k.strip(), v.strip()
            if not k:
                continue
            expired = (v == "" or "max-age=0" in sc.lower()
                       or "expires=thu, 01 jan 1970" in sc.lower())
            if expired:
                if k in d:
                    d.pop(k, None)
                    changed = True
            elif d.get(k) != v:
                d[k] = v
                changed = True
        if changed:
            _cred.cookie = _cookie_str(d)
            if d.get("SESSION", "") != old_session:
                log(_TAG, "HIS 会话 Cookie 已随 Set-Cookie 轮换")


def _denied_kind(status: int, content_type: str, body: str) -> str:
    """返回 auth / permission / ''。"""
    text = (body or "")[:4000]
    low = text.lower()
    if status == 401:
        return "auth"
    if "text/html" in (content_type or "").lower():
        return "auth"
    if "no login" in low or "没有权限" in text or "未登录" in text:
        return "auth"
    if status == 403:
        return "permission"
    return ""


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
    query = f"?{urllib.parse.urlencode(params, doseq=True)}" if params else ""
    data = json.dumps(json_body).encode("utf-8") if json_body is not None else None
    last_err: Exception | None = None
    csrf_retried = False

    for attempt in range(retries):
        cred = _snapshot_cred()
        ep = _resolve_endpoint()
        base = ep["base"]
        url = base + path + query
        _sp = urllib.parse.urlsplit(base)
        origin = f"{_sp.scheme}://{_sp.netloc}"
        headers = {
            "Accept": "application/json, text/plain, */*",
            "Content-Type": "application/json",
            "Referer": f"{origin}/chimera/",
            "Origin": origin,
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                          "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36",
            "X-CSRF-Token": cred.csrf,
            "Cookie": cred.cookie,
        }
        try:
            req = urllib.request.Request(url, data=data, headers=headers, method=method)
            kwargs = {}
            if not ep["verify"]:
                kwargs["context"] = ssl._create_unverified_context()
            with urllib.request.urlopen(req, timeout=timeout, **kwargs) as resp:
                raw = resp.read().decode("utf-8", "replace")
                status = getattr(resp, "status", 200)
                ctype = resp.headers.get("Content-Type", "")
                _set_csrf(resp.headers.get("x-csrf-token", ""))
                _apply_set_cookie(resp.headers)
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
            loc = (e.headers.get("Location", "") if e.headers else "") or ""
            if e.code in (301, 302, 303, 307, 308) \
                    and loc.lower().startswith("https://") \
                    and base.startswith("http://"):
                # HTTP 被重定向到 HTTPS：重新探测，下一轮走 HTTPS（不校验）
                _reset_endpoint()
                last_err = e
                log(_TAG, f"HTTP 重定向到 HTTPS，切换连接方式: {method} {path}")
            else:
                _apply_set_cookie(e.headers)
                new_csrf = (e.headers.get("x-csrf-token", "")
                            if e.headers else "")
                body = ""
                try:
                    body = e.read().decode("utf-8", "replace")
                except Exception:
                    pass
                if new_csrf and new_csrf != cred.csrf and not csrf_retried:
                    # CSRF 轮换：带上新 token 立即重试，不判定为登录失效
                    csrf_retried = True
                    _set_csrf(new_csrf)
                    last_err = e
                    log(_TAG, f"CSRF 轮换，重试: {method} {path}")
                else:
                    kind = _denied_kind(
                        e.code, e.headers.get("Content-Type", "") if e.headers else "", body)
                    if kind == "auth":
                        clear_credential(f"HIS HTTP {e.code}")
                        raise HisAuthExpired(
                            f"HIS Cookie 已失效（{method} {path} → HTTP {e.code}），"
                            f"请到 System 页面更新后重试") from e
                    if kind == "permission":
                        raise HisPermissionDenied(
                            f"HIS 无权限访问（{method} {path} → HTTP {e.code}）") from e
                    last_err = e
                    log(_TAG, f"HTTP {e.code} 重试 {attempt+1}/{retries}: "
                              f"{method} {path}")
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            last_err = e
            if base.startswith("http://"):
                _reset_endpoint()
            log(_TAG, f"网络错误重试 {attempt+1}/{retries}: {method} {path} → "
                      f"{redact_secrets(str(e))}")
        if attempt + 1 < retries:
            time.sleep(retry_delay * (attempt + 1))

    raise HisError(f"HIS 请求失败: {method} {path} → "
                   f"{redact_secrets(str(last_err))}")


# ---------------------------------------------------------------------------
# 门户接口（租户切换 / 当前用户）— 与 chimerasite/api 不同前缀
# ---------------------------------------------------------------------------

def _portal_request(method: str, path: str, *, json_body: dict | None = None,
                    timeout: float = 30, _skip_refresh: bool = False) -> dict:
    ep = _resolve_endpoint()
    sp = urllib.parse.urlsplit(ep["base"])
    url = f"{sp.scheme}://{sp.netloc}{path}"
    cred = _snapshot_cred()
    headers = {
        "Accept": "application/json, text/plain, */*",
        "Content-Type": "application/json",
        "Referer": f"{sp.scheme}://{sp.netloc}/chimera/",
        "Origin": f"{sp.scheme}://{sp.netloc}",
        "X-CSRF-Token": cred.csrf,
        "Cookie": cred.cookie,
    }
    data = json.dumps(json_body).encode("utf-8") if json_body is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    kwargs = {}
    if not ep["verify"]:
        kwargs["context"] = ssl._create_unverified_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, **kwargs) as resp:
            raw = resp.read().decode("utf-8", "replace")
            ctype = resp.headers.get("Content-Type", "")
            _set_csrf(resp.headers.get("x-csrf-token", ""))
            _apply_set_cookie(resp.headers)
        if _is_auth_failure(getattr(resp, "status", 200), ctype, raw):
            raise HisAuthExpired("HIS 门户会话已失效")
        _mark_ok()
        return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        _apply_set_cookie(e.headers)
        body = ""
        try:
            body = e.read().decode("utf-8", "replace")
        except Exception:
            pass
        if e.code in (401, 403) and not _skip_refresh:
            # 刷新 x-csrf-token 后重试一次（门户会轮换 token）
            if refresh_csrf():
                return _portal_request(method, path, json_body=json_body,
                                       timeout=timeout, _skip_refresh=True)
        if _is_auth_failure(e.code, e.headers.get("Content-Type", "") if e.headers else "",
                            body):
            clear_credential(f"HIS 门户 HTTP {e.code}")
            raise HisAuthExpired(
                "HIS Cookie 已失效，请到 System 页面更新后重试") from e
        raise HisError(f"HIS 门户请求失败: {method} {path} → HTTP {e.code}") from e
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise HisError(f"HIS 门户请求失败: {method} {path} → "
                       f"{redact_secrets(str(e))}") from e


def refresh_csrf() -> bool:
    """从 workspace/current 响应头刷新 x-csrf-token。"""
    try:
        _portal_request(
            "GET", "/portalsite/services/jalor/web/support/workspace/current",
            timeout=15, _skip_refresh=True)
        return True
    except Exception:
        return False


def get_current_user() -> dict:
    d = _portal_request("GET", "/portalsite/sys/getCurrentUser", timeout=20)
    return d.get("obj") or {}


def list_tenants(user_id: str) -> list[dict]:
    """当前用户可见的租户列表（含 tid/name）。"""
    d = _portal_request(
        "GET", f"/portalsite/tenant/getTenantByUserId?userId={urllib.parse.quote(str(user_id))}",
        timeout=30)
    return d.get("list") or []


_tenant_lock = threading.RLock()
_tenant_tid = ""


def switch_tenant(tid: str) -> None:
    """切换当前会话租户（服务端状态，拉取结束后需切回）。"""
    global _tenant_tid
    if not tid:
        return
    _portal_request("POST", "/portalsite/tenant/setUserTenant",
                    json_body={"tid": tid}, timeout=30)
    _tenant_tid = tid


def tenant_scope(tid: str):
    """在指定租户下执行一段逻辑，结束后切回原租户。

    租户是服务端会话状态，必须串行：拉取和评测取详情都通过此锁，
    避免并发请求把会话切到别的租户。
    """

    class _Scope:
        prev = ""

        def __enter__(self):
            global _tenant_tid
            _tenant_lock.acquire()
            self.prev = _tenant_tid
            if not self.prev:
                try:
                    self.prev = str(get_current_user().get("tid") or "")
                except Exception:
                    self.prev = ""
            if tid and tid != self.prev:
                switch_tenant(tid)
            return self

        def __exit__(self, exc_type, exc, tb):
            global _tenant_tid
            try:
                if self.prev and _tenant_tid != self.prev:
                    switch_tenant(self.prev)
            except Exception as e:
                log(_TAG, f"切回租户 {self.prev} 失败: {redact_secrets(str(e))}")
            finally:
                _tenant_lock.release()
            return False

    return _Scope()


# ---------------------------------------------------------------------------
# 读取接口
# ---------------------------------------------------------------------------

def list_all_projects(page_size: int = 500) -> list[dict]:
    """跨租户全部项目（/project/all，带 sepTenantId）。"""
    page = 1
    out: list[dict] = []
    while True:
        d = _request("GET", "/project/all", params={
            "page": page, "pageSize": page_size}, timeout=90)
        obj = d.get("obj") or {}
        rows = obj.get("projects") or obj.get("list") or []
        out.extend(r for r in rows if isinstance(r, dict))
        total = int(obj.get("total") or len(out))
        if not rows or len(out) >= total:
            break
        page += 1
    return out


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
