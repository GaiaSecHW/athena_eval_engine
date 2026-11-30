"""平台对接 — 项目/任务/trace 发现。

配置来自 config_loader（dev: port-forward / k8s: ConfigMap）。
trace 文件：k8s 部署时 DATA_ROOT 直接挂载可读；dev 时 kubectl exec 到 schedule pod。
"""
from __future__ import annotations
import glob
import json
import logging
import os
import re
import shutil
import subprocess
import threading
import time
import urllib.request
from urllib.error import URLError, HTTPError
from urllib.parse import urlencode
from ..config_loader import PROJECT_API, SCHEDULE_API, VULN_API_URL, PLATFORM_TOKEN, DATA_ROOT

# k8s 部署时 /data 直接挂载；dev 时 DATA_ROOT 不存在 → 走 kubectl exec
_K8S_MODE = os.path.isdir(DATA_ROOT)


def _find_kubectl() -> str:
    """查找 kubectl 可执行文件路径（WinGet / Program Files / PATH），带缓存。"""
    global _kubectl_cache
    if _kubectl_cache:
        return _kubectl_cache
    k = shutil.which("kubectl")
    if k:
        _kubectl_cache = k
        return k
    for p in (
        os.path.join(os.environ.get("LOCALAPPDATA", ""),
                     "Microsoft", "WinGet", "Packages",
                     "Kubernetes.kubectl_Microsoft.Winget.Source_8wekyb3d8bbwe"),
        os.path.join(os.environ.get("ProgramFiles", ""), "Kubernetes", "bin"),
        r"C:\Program Files\Kubernetes\bin",
    ):
        exe = os.path.join(p, "kubectl.exe")
        if os.path.isfile(exe):
            _kubectl_cache = exe
            return exe
    _kubectl_cache = "kubectl"
    return _kubectl_cache  # fallback

_SCHED_LABEL = "app=chirmera-platform-schedule"  # schedule pod 标签选择器
_sched_pod_cache: str | None = None
_kubectl_cache: str | None = None
_vuln_case_cache: dict[str, tuple[float, dict]] = {}
_vuln_case_cache_lock = threading.Lock()
_VULN_CASE_CACHE_SECONDS = 60
_VULN_CASE_MAX_PAGES = 100
_alive_task_cache: dict[str, tuple[float, frozenset[str], frozenset[str]]] = {}
_alive_task_cache_lock = threading.Lock()
_ALIVE_TASK_CACHE_SECONDS = 60.0
_CVULN_CASE_ID_RE = re.compile(r"漏洞\s*ID\s*[:：]\s*([^\s]+)")
_TASK_PATH_RE = re.compile(r"/tasks/([0-9a-f]{24})(?:/|$)")
_logger = logging.getLogger(__name__)


def _get_sched_pod() -> str:
    """dev 模式：按 label 动态获取 schedule pod 名称（缓存）。"""
    global _sched_pod_cache
    if _sched_pod_cache:
        return _sched_pod_cache
    env = dict(os.environ, MSYS_NO_PATHCONV="1")
    cmd = [_find_kubectl(), "-n", "secflow-ns", "get", "pod", "-l", _SCHED_LABEL,
           "-o", "jsonpath={.items[0].metadata.name}"]
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", timeout=10, env=env)
    pod = r.stdout.strip()
    if not pod:
        raise RuntimeError(f"找不到 schedule pod（label={_SCHED_LABEL}）")
    _sched_pod_cache = pod
    return pod


def _get(url, *, retries: int = 20, retry_delay: float = 5.0):
    from ..infrastructure.http_client import http_get
    return http_get(url, retries=retries, retry_delay=retry_delay, log_tag="PLATFORM")


def get_projects(page_size: int = 1000):
    """获取全部项目（分页拉取，按更新时间倒序）。"""
    all_items = []
    page = 1
    while True:
        d = _get(f"{PROJECT_API}/api/project?pageNum={page}&pageSize={page_size}&sort_by=updated_at&sort_direction=desc")
        items = d.get("projects", []) if isinstance(d, dict) else d
        if not items:
            break
        all_items.extend(items)
        if len(items) < page_size:
            break
        page += 1
    return [{"id": p["id"], "name": p.get("name"),
             "department_id": p.get("department_id"),
             "department_name": p.get("department_name"),
             "product_path": p.get("category_path") or p.get("category_node_name"),
             "category": p.get("category"),
             "k8s_namespace": p.get("k8s_namespace"),
             "owner_name": p.get("owner_name"),
             "description": p.get("description"),
             "created_at": p.get("created_at"),
             "updated_at": p.get("updated_at")} for p in all_items]


def get_tasks(project_id: str | None = None, page_size: int = 200, status_filter: str | None = None):
    """返回全部任务（含各状态，自动分页拉全量）；status_filter 传状态字符串可过滤。"""
    if project_id:
        base_url = f"{SCHEDULE_API}/api/chirmera-platform-schedule/projects/{project_id}/user-tasks"
    else:
        base_url = f"{SCHEDULE_API}/api/chirmera-platform-schedule/tasks"
    out = []
    page = 1
    while True:
        url = f"{base_url}?page={page}&page_size={page_size}&sort_by=created_at&sort_direction=desc"
        d = _get(url)
        items = d.get("items") or d.get("data", {}).get("items", []) if isinstance(d, dict) else d
        if not items:
            break
        for t in items:
            st = (t.get("display_status") or t.get("status") or "").lower()
            if status_filter and st != status_filter:
                continue
            # 测试对象：取 inputs 的 display_name/input_label 汇总
            _inputs = t.get("inputs") or []
            _labels = [i.get("display_name") or i.get("input_label") or "" for i in _inputs]
            test_target = "，".join(filter(None, _labels)) or None
            out.append({"id": t.get("id"), "project_id": t.get("project_id"),
                         "name": t.get("name"), "status": t.get("display_status") or t.get("status"),
                         "task_type": t.get("task_type"),  # 工具（内置枚举或工具注册中心 id）
                         "test_target": test_target,  # 测试对象（inputs 汇总）
                         "created_by": t.get("created_by") or "",  # 任务创建人（工号）
                         "created_at": t.get("created_at"),
                         "updated_at": t.get("updated_at"),
                         "started_at": t.get("started_at"),
                         "finished_at": t.get("finished_at")})
        if len(items) < page_size:
            break
        page += 1
    return out


def _task_source_paths(task: dict | None, project_id: str) -> list[str]:
    """从平台任务 inputs 提取源码/软件目录的本地绝对路径。

    target_path 以 / 开头但相对项目根（如 /user_input/code/<hash>），
    按 DATA_ROOT/<project_id> 拼接；没有 target_path 时用 resolved_path。
    只取 code/software 两类输入。
    """
    if not isinstance(task, dict):
        return []
    root = os.path.abspath(DATA_ROOT)
    paths: list[str] = []
    for item in (task.get("inputs") or []):
        if not isinstance(item, dict):
            continue
        input_type = str(item.get("input_type") or "").strip().lower()
        if input_type not in ("code", "software"):
            continue
        target = str(item.get("target_path") or "").strip()
        if target:
            path = os.path.join(root, str(project_id), target.lstrip("/"))
        else:
            path = str(item.get("resolved_path") or "").strip()
        if path and path not in paths:
            paths.append(path)
    return paths


def get_task_detail(project_id: str, task_id: str) -> dict | None:
    """单个平台任务详情（含 inputs）；失败返回 None，不阻断调用方。"""
    if not project_id or not task_id:
        return None
    url = (f"{SCHEDULE_API}/api/chirmera-platform-schedule/projects/"
           f"{project_id}/user-tasks/{task_id}")
    try:
        from ..infrastructure.http_client import http_get
        d = http_get(url, retries=2, retry_delay=1.0, timeout=5,
                     log_tag="PLATFORM")
        return d if isinstance(d, dict) else None
    except Exception as e:
        _logger.warning("获取任务详情失败 %s/%s: %s", project_id, task_id, e)
        return None


def get_task_source_paths(project_id: str, task_id: str) -> list[str]:
    """任务源码目录的本地绝对路径（平台 inputs 里登记的 code/software 目录）。"""
    return _task_source_paths(get_task_detail(project_id, task_id), project_id)


def filter_alive_tasks(project_id: str, task_ids, *,
                       timeout: float = 5.0, retries: int = 2) -> set[str]:
    """返回 task_ids 中在 schedule 服务里存在且未删除的子集（60s 缓存）。

    与漏洞中心 case 列表的软删任务过滤同一口径（batch-alive 接口）：
    任务被删除后，告警中心会隐藏其全部 case，重跑必然在 INGESTING 因基线为空失败。

    接口调用失败时抛异常——"无法校验"不能当成"任务已删除"。
    纯展示用途的调用方可传较小的 timeout/retries（如 2s/1 次）快速失败，
    避免 schedule 服务异常时把页面拖住十几秒。
    """
    if not project_id or not task_ids:
        return set()
    requested = frozenset(str(t) for t in task_ids)
    now = time.monotonic()
    with _alive_task_cache_lock:
        cached = _alive_task_cache.get(project_id)
    if cached and now - cached[0] < _ALIVE_TASK_CACHE_SECONDS and requested <= cached[1]:
        return set(requested & cached[2])

    from ..infrastructure.http_client import http_post
    url = (f"{SCHEDULE_API}/api/chirmera-platform-schedule/projects/"
           f"{project_id}/user-tasks/batch-alive")
    data = http_post(url, json_body={"task_ids": sorted(requested)},
                     retries=retries, retry_delay=1.0, timeout=timeout,
                     log_tag="PLATFORM")
    if not isinstance(data, dict) or data.get("alive_task_ids") is None:
        raise RuntimeError(f"batch-alive 响应异常: {data!r}")
    alive = frozenset(str(t) for t in data.get("alive_task_ids") or [])
    with _alive_task_cache_lock:
        _alive_task_cache[project_id] = (now, requested, alive)
    return set(requested & alive)


def is_task_alive(project_id: str, task_id: str) -> bool:
    """任务是否在 schedule 服务中存在且未删除。"""
    if not project_id or not task_id:
        return False
    return str(task_id) in filter_alive_tasks(project_id, [task_id])


def _get_vuln_case_index(project_id: str) -> dict | None:
    """返回 case_id → case 元数据索引，供 CVuln trace 关联平台任务。

    漏洞平台是任务归属的正式来源；接口短暂不可用时返回 None，调用方再
    从 trace prompt 中的历史记忆路径回退推断任务 ID。
    """
    # 并发调用时在首个请求完成前持锁，避免重复拉取整个项目的 case 列表。
    with _vuln_case_cache_lock:
        cached = _vuln_case_cache.get(project_id)
        if cached and time.monotonic() - cached[0] < _VULN_CASE_CACHE_SECONDS:
            return cached[1]

        index = {}
        page = 1
        try:
            while page <= _VULN_CASE_MAX_PAGES:
                query = urlencode({"project_id": project_id, "page": page, "page_size": 200,
                                   "sort_field": "created_at", "sort_direction": "desc"})
                data = _get(f"{VULN_API_URL.rstrip('/')}/api/vuln/cases?{query}")
                batch = data.get("items", []) if isinstance(data, dict) else []
                total = data.get("total", len(index)) if isinstance(data, dict) else len(index)
                new_cases = 0
                for case in batch:
                    if not isinstance(case, dict) or not case.get("id") or case["id"] in index:
                        continue
                    source_task = case.get("source_task") or {}
                    metadata_source = (case.get("metadata") or {}).get("source") or {}
                    index[case["id"]] = {
                        "task_id": source_task.get("task_id") or metadata_source.get("task_id"),
                        "title": case.get("title") or (case.get("display_summary") or {}).get("title"),
                    }
                    new_cases += 1
                if not batch or len(index) >= total:
                    break
                if not new_cases:
                    _logger.warning("漏洞 case 接口分页无新增记录，停止读取：project_id=%s page=%s",
                                    project_id, page)
                    break
                page += 1
            else:
                _logger.warning("漏洞 case 接口超过最大分页数，停止读取：project_id=%s max_pages=%s",
                                project_id, _VULN_CASE_MAX_PAGES)
        except Exception:
            _logger.warning("读取漏洞 case 索引失败，将使用 trace prompt 回退关联：project_id=%s",
                            project_id, exc_info=True)
            return None

        _vuln_case_cache[project_id] = (time.monotonic(), index)
        return index


def _cvuln_trace_metadata(path: str) -> dict | None:
    """从 CVuln 单文件 trace 读取 case ID 和 prompt 中的兜底任务 ID。"""
    try:
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if event.get("type") != "message":
                    continue
                message = event.get("message") or {}
                if message.get("role") != "user":
                    continue
                content = message.get("content") or []
                text = "\n".join(str(c.get("text", "")) for c in content if isinstance(c, dict))
                case_match = _CVULN_CASE_ID_RE.search(text)
                task_ids = _TASK_PATH_RE.findall(text)
                return {"case_id": case_match.group(1) if case_match else None,
                        "fallback_task_id": task_ids[-1] if task_ids else None}
    except (OSError, UnicodeDecodeError):
        return None
    return None


def _cvuln_trace_item(path: str, mtime: float | None, metadata: dict,
                      case_index: dict | None, task_id: str,
                      trust_dir: bool = False) -> dict | None:
    """按当前平台任务过滤一份 CVuln case 文件。

    trust_dir=True 表示文件来自任务级目录
    ``tasks/{task_id}/c_vuln_verify``，目录本身已按任务隔离，
    不再依赖 case API / prompt 反推任务 ID。
    """
    case_id = metadata.get("case_id")
    case = case_index.get(case_id, {}) if case_index is not None and case_id else {}
    if trust_dir:
        source_task_id = task_id
    else:
        source_task_id = case.get("task_id") or metadata.get("fallback_task_id")
        if source_task_id != task_id:
            return None
    return {
        "path": path, "tool_task_id": "", "kind": "cvuln_verify_session",
        "trace_kind": "cvuln_verify", "file": case_id or os.path.basename(path),
        "case_id": case_id, "case_title": case.get("title"),
        "source_task_id": source_task_id, "mtime": mtime,
    }


def _cvuln_trace_group(root: str, task_id: str, files: list[dict]) -> dict | None:
    """把同一平台任务的多个 CVuln case 文件作为一条集合 trace 返回。"""
    if not files:
        return None
    mtimes = [item["mtime"] for item in files if item.get("mtime") is not None]
    case_ids = sorted({item["case_id"] for item in files if item.get("case_id")})
    return {
        "path": root, "tool_task_id": "", "kind": "cvuln_verify_session",
        "trace_kind": "cvuln_verify", "file": "CVulnVerify 验证集合",
        "file_count": len(files), "source_task_id": task_id,
        # 供创建评测时与 benchmark 求交集，确保解析、匹配、报告使用同一批 case。
        "case_ids": case_ids,
        "mtime": max(mtimes) if mtimes else None,
    }


def _cvuln_task_dir(project_id: str, task_id: str) -> tuple[str, bool]:
    """返回 CVuln trace 根目录及是否为任务级目录。

    新布局：``tasks/{task_id}/c_vuln_verify``（任务隔离，优先使用）。
    旧布局：``tasks/c_vuln_verify``（项目共享，需按 case/task 过滤）。
    任务级目录不存在（或无 jsonl）时回退旧布局。
    """
    tasks_dir = os.path.join(DATA_ROOT, project_id, "tasks")
    if task_id:
        per_task = os.path.join(tasks_dir, task_id, "c_vuln_verify")
        if os.path.isdir(per_task) and glob.glob(os.path.join(per_task, "*.jsonl")):
            return per_task, True
    return os.path.join(tasks_dir, "c_vuln_verify"), False


def _scan_cvuln_dir(project_id: str, task_id: str, out: list) -> None:
    """挂载模式：聚合 CVuln case 文件。

    优先读任务级目录 tasks/{task_id}/c_vuln_verify；
    目录不存在时回退共享目录 tasks/c_vuln_verify，并按任务过滤。
    """
    root, trust_dir = _cvuln_task_dir(project_id, task_id)
    if not os.path.isdir(root):
        return
    case_index = _get_vuln_case_index(project_id)
    matched = []
    for path in glob.glob(os.path.join(root, "*.jsonl")):
        metadata = _cvuln_trace_metadata(path) or {}
        try:
            mtime = os.path.getmtime(path)
        except OSError:
            mtime = None
        item = _cvuln_trace_item(path, mtime, metadata, case_index, task_id,
                                 trust_dir=trust_dir)
        if item:
            matched.append(item)
    group = _cvuln_trace_group(root, task_id, matched)
    if group:
        out.append(group)


def _classify_trace(p: str, mtime: float | None = None) -> dict:
    """分类单个 trace 文件。"""
    # Normalize path separators for consistent matching
    norm_path = p.replace("\\", "/")
    if not norm_path.startswith("/"):
        norm_path = "/" + norm_path
    tool_task_id = ""
    kind = "other"
    trace_kind = "other"
    if "opencode.db" in p:
        kind = "opencode_session"
        trace_kind = "turing"
        if "/tools/" in norm_path:
            seg = norm_path.split("/tools/")[1]
            tool_task_id = seg.split("/")[0] if seg else ""
    elif "findings.db" in p:
        # SecMate 内部 DB，不作为 trace 文件
        kind = "findings"
        trace_kind = "other"
    elif p.endswith(".jsonl"):
        if "/session/WebVerify/" in norm_path:
            kind = "webverify_session"
            trace_kind = "webvulnverify"
        else:
            kind = "turing_session"
            trace_kind = "argo"
    return {"path": p, "tool_task_id": tool_task_id, "kind": kind, "trace_kind": trace_kind,
            "file": os.path.basename(p), "file_count": 1, "mtime": mtime}


def _make_session_dir_trace(dir_path: str, mtime: float | None) -> dict:
    """构造 session 目录 trace（整个 session 目录作为一个 trace）。"""
    # Normalize path separators for consistent matching
    norm_path = dir_path.replace("\\", "/")
    if not norm_path.startswith("/"):
        norm_path = "/" + norm_path
    tool_task_id = ""
    trace_kind = "other"
    if norm_path.endswith("/session/secmate") or norm_path.endswith("/.worker-config/projects"):
        kind = "secmate_session"
        trace_kind = "secmate"
        tool_task_id = ""
    elif "/tools/" in norm_path:
        kind = "argo_session"
        trace_kind = "argo"
        seg = norm_path.split("/tools/")[1]
        tool_task_id = seg.split("/")[0] if seg else ""
    elif os.path.basename(norm_path.rstrip("/")) == "c_vuln_verify":
        # tasks/c_vuln_verify（共享）与 tasks/{task_id}/c_vuln_verify（任务级）
        kind = "cvuln_verify_session"
        trace_kind = "cvuln_verify"
    elif norm_path.endswith("/session/dataflow_vuln_scan") or "/dataflow_vuln_scan/" in norm_path:
        kind = "dataflow_session"
        trace_kind = "dataflow"
    elif "/session/WebVerify" in norm_path:
        kind = "webverify_session"
        trace_kind = "webvulnverify"
    else:
        kind = "session"
        trace_kind = "argo"
    # 取上一级目录名（session 的父目录，如 argo-20260823_023850-03d75c31 或 task_id）
    parent = os.path.basename(os.path.dirname(dir_path.rstrip("/")))
    return {"path": dir_path, "tool_task_id": tool_task_id, "kind": kind, "trace_kind": trace_kind,
            "file": parent, "mtime": mtime}



def _count_jsonl_shallow(d: str, exclude_subdirs: tuple = ()) -> tuple[int, float]:
    """统计目录下 .jsonl 文件数和最新 mtime（浅层：当前目录 + 一层子目录）。

    比 glob(recursive=True) 快得多——只 os.scandir 两次，不遍历整棵树。
    """
    count = 0
    latest_mt = 0.0
    subdirs = []
    try:
        for entry in os.scandir(d):
            if entry.is_file() and entry.name.endswith(".jsonl"):
                count += 1
                try:
                    mt = entry.stat().st_mtime
                    if mt > latest_mt:
                        latest_mt = mt
                except OSError:
                    pass
            elif entry.is_dir():
                if entry.name in exclude_subdirs:
                    continue
                subdirs.append(entry.path)
    except OSError:
        pass
    for sub in subdirs:
        try:
            for entry in os.scandir(sub):
                if entry.is_file() and entry.name.endswith(".jsonl"):
                    count += 1
                    try:
                        mt = entry.stat().st_mtime
                        if mt > latest_mt:
                            latest_mt = mt
                    except OSError:
                        pass
        except OSError:
            pass
    return count, latest_mt


def _count_jsonl_deep(d: str, exclude_files: tuple = (), max_depth: int | None = None) -> tuple[int, float]:
    """统计目录下所有 .jsonl（含子目录递归），用于 dataflow 等深层结构。

    max_depth: None=无限递归, 1=只扫一层子目录, 2=两层
    """
    count = 0
    latest_mt = 0.0
    try:
        for entry in os.scandir(d):
            if entry.is_file() and entry.name.endswith(".jsonl"):
                if exclude_files and any(ex in entry.name for ex in exclude_files):
                    continue
                count += 1
                try:
                    mt = entry.stat().st_mtime
                    if mt > latest_mt:
                        latest_mt = mt
                except OSError:
                    pass
            elif entry.is_dir() and (max_depth is None or max_depth > 0):
                new_depth = max_depth - 1 if max_depth is not None else None
                c, mt = _count_jsonl_deep(entry.path, exclude_files, new_depth)
                count += c
                if mt > latest_mt:
                    latest_mt = mt
    except OSError:
        pass
    return count, latest_mt


def _scan_dir(base: str, out: list) -> None:
    """k8s 模式：按固定路径检查目录是否存在，不递归 glob。

    目录结构固定：
      {base}/session/                         ← Argo/Turing session
      {base}/session/dataflow_vuln_scan/      ← Dataflow
      {base}/tools/{tool}/session/WebVerify/   ← WebVulnVerify
      {base}/tools/{tool}/run/.worker-config/projects/ ← SecMate
      {base}/tools/{tool}/*.db                 ← findings.db / opencode.db
      {base}/tools/{tool}/run/findings.db
      {base}/tools/{tool}/run/trace/trace.db
    """
    if not os.path.isdir(base):
        return

    # 1. session 目录（顶层 {base}/session）
    session_dir = os.path.join(base, "session")
    if os.path.isdir(session_dir):
        cnt, mt = _count_jsonl_shallow(session_dir,
                                       exclude_subdirs=("dataflow_vuln_scan", "WebVerify"))
        if cnt > 0:
            t = _make_session_dir_trace(session_dir, mt or None)
            t["file_count"] = cnt
            out.append(t)

    # 2. dataflow_vuln_scan 目录
    dfs_dir = os.path.join(base, "session", "dataflow_vuln_scan")
    if os.path.isdir(dfs_dir):
        cnt, mt = _count_jsonl_deep(dfs_dir, exclude_files=("system-prompt",))
        if cnt > 0:
            t = _make_session_dir_trace(dfs_dir, mt or None)
            t["file_count"] = cnt
            out.append(t)

    # 2b. WebVerify 目录（顶层 {base}/session/WebVerify）
    wv_dir = os.path.join(base, "session", "WebVerify")
    if os.path.isdir(wv_dir):
        cnt, mt = _count_jsonl_shallow(wv_dir)
        if cnt > 0:
            t = _make_session_dir_trace(wv_dir, mt or None)
            t["file_count"] = cnt
            out.append(t)

    # 3. tools/ 下的各工具目录
    tools_dir = os.path.join(base, "tools")
    if os.path.isdir(tools_dir):
        try:
            tool_dirs = [e.path for e in os.scandir(tools_dir) if e.is_dir()]
        except OSError:
            tool_dirs = []
        for tool_dir in tool_dirs:
            # 3a. WebVerify 目录
            wv_dir = os.path.join(tool_dir, "session", "WebVerify")
            if os.path.isdir(wv_dir):
                cnt, mt = _count_jsonl_shallow(wv_dir)
                if cnt > 0:
                    t = _make_session_dir_trace(wv_dir, mt or None)
                    t["file_count"] = cnt
                    out.append(t)

            # 3b. SecMate transcript 目录
            sm_dir = os.path.join(tool_dir, "run", ".worker-config", "projects")
            if os.path.isdir(sm_dir) and "restart-backups" not in tool_dir:
                cnt, mt = _count_jsonl_deep(sm_dir, max_depth=1)
                if cnt > 0:
                    t = _make_session_dir_trace(sm_dir, mt or None)
                    t["file_count"] = cnt
                    out.append(t)

            # 3c. opencode.db（Turing SQLite，固定路径）
            # findings.db / trace.db 是 SecMate 内部 DB，由 SecMateTraceParser 自行读取，不作为 trace 扫描
            for db_rel in ["session/opencode/opencode.db"]:
                db_path = os.path.join(tool_dir, *db_rel.split("/"))
                if os.path.isfile(db_path):
                    try:
                        mt = os.path.getmtime(db_path)
                    except OSError:
                        mt = None
                    out.append(_classify_trace(db_path, mt))

    # 4. 顶层 .db 文件
    try:
        for entry in os.scandir(base):
            if entry.is_file() and entry.name.endswith(".db"):
                try:
                    mt = entry.stat().st_mtime
                except OSError:
                    mt = None
                out.append(_classify_trace(entry.path, mt))
    except OSError:
        pass


def _kubectl_find_dirs(pod: str, base: str, dir_name: str, env: dict) -> list[dict]:
    """dev 模式：kubectl exec 找指定名称的目录，统计 .jsonl 文件。"""
    out = []
    cmd = [_find_kubectl(), "-n", "secflow-ns", "exec", pod, "--",
           "find", base, "-type", "d", "-name", dir_name,
           "-printf", "%T@ %p\n"]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", timeout=60, env=env)
        for line in (r.stdout or "").splitlines():
            line = line.strip()
            if not line:
                continue
            parts = line.split(" ", 1)
            mt = None; p = line
            if len(parts) == 2 and parts[0].replace(".", "").isdigit():
                try: mt = float(parts[0])
                except ValueError: mt = None
                p = parts[1]
            cmd2 = [_find_kubectl(), "-n", "secflow-ns", "exec", pod, "--",
                    "find", p, "-maxdepth", "1", "-name", "*.jsonl", "-printf", "%T@ %p\n"]
            r2 = subprocess.run(cmd2, capture_output=True, text=True, encoding="utf-8", timeout=30, env=env)
            jsonl_lines = [l for l in (r2.stdout or "").splitlines() if l.strip()]
            if not jsonl_lines:
                continue
            latest_mt = mt or 0.0
            for jl in jsonl_lines:
                jl_parts = jl.split(" ", 1)
                if len(jl_parts) == 2 and jl_parts[0].replace(".", "").isdigit():
                    try:
                        jmt = float(jl_parts[0])
                        if jmt > latest_mt:
                            latest_mt = jmt
                    except ValueError:
                        pass
            t = _make_session_dir_trace(p, latest_mt if latest_mt > 0 else None)
            t["file_count"] = len(jsonl_lines)
            out.append(t)
    except Exception:
        pass
    return out


def _kubectl_find(base: str) -> list[dict]:
    """dev 模式：kubectl exec 找 session 目录 + .db 文件。"""
    env = dict(os.environ, MSYS_NO_PATHCONV="1")
    pod = _get_sched_pod()
    out = []
    # 1+2. 找 session 目录和 WebVerify 目录（逻辑相同，dir_name 不同）
    out.extend(_kubectl_find_dirs(pod, base, "session", env))
    out.extend(_kubectl_find_dirs(pod, base, "WebVerify", env))
    # 2b. 找 dataflow_vuln_scan 目录（新工具：.../session/dataflow_vuln_scan/<dvs_run>/*.jsonl）
    cmd = [_find_kubectl(), "-n", "secflow-ns", "exec", pod, "--",
           "find", base, "-type", "d", "-name", "dataflow_vuln_scan",
           "-printf", "%T@ %p\n"]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=60, env=env)
        for line in (r.stdout or "").splitlines():
            line = line.strip()
            if not line:
                continue
            parts = line.split(" ", 1)
            mt = None; p = line
            if len(parts) == 2 and parts[0].replace(".", "").isdigit():
                try: mt = float(parts[0])
                except ValueError: mt = None
                p = parts[1]
            # 递归统计该目录下的 .jsonl 文件数（含 dvs_* 子目录，排除 system-prompt 旁路文件）
            cmd2 = [_find_kubectl(), "-n", "secflow-ns", "exec", pod, "--",
                    "find", p, "-name", "*.jsonl", "-printf", "%T@ %p\n"]
            r2 = subprocess.run(cmd2, capture_output=True, text=True, timeout=30, env=env)
            jsonl_lines = [l for l in (r2.stdout or "").splitlines()
                           if l.strip() and "system-prompt" not in l]
            if not jsonl_lines:
                continue
            latest_mt = mt or 0.0
            for jl in jsonl_lines:
                jl_parts = jl.split(" ", 1)
                if len(jl_parts) == 2 and jl_parts[0].replace(".", "").isdigit():
                    try:
                        jmt = float(jl_parts[0])
                        if jmt > latest_mt:
                            latest_mt = jmt
                    except ValueError:
                        pass
            t = _make_session_dir_trace(p, latest_mt if latest_mt > 0 else None)
            t["file_count"] = len(jsonl_lines)
            out.append(t)
    except Exception:
        pass
    # 2c. SecMate transcripts: secmate-*/run/.worker-config/projects 目录（含子目录 *.jsonl）
    cmd = [_find_kubectl(), "-n", "secflow-ns", "exec", pod, "--",
           "find", base, "-type", "d", "-path", "*/secmate-*/run/.worker-config/projects",
           "-not", "-path", "*/restart-backups/*",
           "-printf", "%T@ %p\n"]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=60, env=env)
        for line in (r.stdout or "").splitlines():
            parts = line.strip().split(" ", 1)
            if len(parts) != 2:
                continue
            try:
                mt = float(parts[0])
            except ValueError:
                mt = None
            p = parts[1]
            # 统计 projects/*/ 下的 .jsonl 文件
            cmd2 = [_find_kubectl(), "-n", "secflow-ns", "exec", pod, "--",
                    "find", p, "-mindepth", "2", "-name", "*.jsonl", "-printf", "%T@ %p\n"]
            r2 = subprocess.run(cmd2, capture_output=True, text=True, timeout=30, env=env)
            lines = [value for value in (r2.stdout or "").splitlines() if value.strip()]
            if not lines:
                continue
            latest_mt = mt or 0.0
            for value in lines:
                parts = value.split(" ", 1)
                if len(parts) == 2:
                    try:
                        latest_mt = max(latest_mt, float(parts[0]))
                    except ValueError:
                        pass
            t = _make_session_dir_trace(p, latest_mt or None)
            t["file_count"] = len(lines)
            out.append(t)
    except Exception:
        pass
    # 3. 找 .db 文件
    cmd = [_find_kubectl(), "-n", "secflow-ns", "exec", pod, "--",
           "find", base, "-name", "*.db", "-printf", "%T@ %p\n"]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", timeout=60, env=env)
        for line in (r.stdout or "").splitlines():
            line = line.strip()
            if not line:
                continue
            parts = line.split(" ", 1)
            mt = None; p = line
            if len(parts) == 2 and parts[0].replace(".", "").isdigit():
                try: mt = float(parts[0])
                except ValueError: mt = None
                p = parts[1]
            out.append(_classify_trace(p, mt))
    except Exception:
        pass
    return out


def _kubectl_has_jsonl(pod: str, remote_dir: str, env: dict) -> bool:
    """dev 模式：判断远端目录下是否有 .jsonl 文件。"""
    cmd = [_find_kubectl(), "-n", "secflow-ns", "exec", pod, "--",
           "find", remote_dir, "-maxdepth", "1", "-name", "*.jsonl", "-print", "-quit"]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                           timeout=30, env=env)
        return bool((r.stdout or "").strip())
    except Exception:
        return False


def _kubectl_scan_cvuln_dir(project_id: str, task_id: str) -> list[dict]:
    """开发模式：聚合 CVuln case 文件。

    优先任务级目录 tasks/{task_id}/c_vuln_verify，不存在时回退共享目录。
    """
    env = dict(os.environ, MSYS_NO_PATHCONV="1")
    try:
        pod = _get_sched_pod()
    except Exception:
        return []
    base = f"{DATA_ROOT}/{project_id}/tasks"
    root = ""
    trust_dir = False
    if task_id:
        candidate = f"{base}/{task_id}/c_vuln_verify"
        if _kubectl_has_jsonl(pod, candidate, env):
            root, trust_dir = candidate, True
    if not root:
        shared = f"{base}/c_vuln_verify"
        if not _kubectl_has_jsonl(pod, shared, env):
            return []
        root = shared
    script = r'''
import glob, json, os, re, sys
case_re = re.compile(r"漏洞\s*ID\s*[:：]\s*([^\s]+)")
task_re = re.compile(r"/tasks/([0-9a-f]{24})(?:/|$)")
for path in glob.glob(os.path.join(sys.argv[1], "*.jsonl")):
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                try: event = json.loads(line)
                except json.JSONDecodeError: continue
                message = event.get("message") or {}
                if event.get("type") != "message" or message.get("role") != "user": continue
                text = "\n".join(str(c.get("text", "")) for c in (message.get("content") or []) if isinstance(c, dict))
                cm = case_re.search(text); task_ids = task_re.findall(text)
                print(json.dumps({"path": path, "mtime": os.path.getmtime(path),
                                  "case_id": cm.group(1) if cm else None,
                                  "fallback_task_id": task_ids[-1] if task_ids else None}))
                break
    except (OSError, UnicodeDecodeError): pass
'''
    try:
        cmd = [_find_kubectl(), "-n", "secflow-ns", "exec", pod, "--",
               "python3", "-c", script, root]
        result = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                                timeout=90, env=env)
    except Exception:
        return []
    case_index = _get_vuln_case_index(project_id)
    matched = []
    for line in (result.stdout or "").splitlines():
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        item = _cvuln_trace_item(record.get("path", ""), record.get("mtime"), record,
                                 case_index, task_id, trust_dir=trust_dir)
        if item:
            matched.append(item)
    group = _cvuln_trace_group(root, task_id, matched)
    return [group] if group else []


def discover_mining_trace(project_id: str, task_id: str) -> tuple[str, str] | None:
    """自动发现挖掘 trace 的 trace_kind 和 source_uri。

    返回 (trace_kind, source_uri) 或 None。
    source_uri 对于 turing 是 .db 文件路径，对于其他是目录路径。

    按各适配器定义的绝对路径扫描：
    - secmate:      tasks/{task_id}/tools/secmate-*/run/.worker-config/projects/*/ 有 .jsonl
    - argo:         tasks/{task_id}/session/argo/ 有 .jsonl
    - turing:       tasks/{task_id}/tools/Turing-*/session/opencode/opencode.db 存在
    - dataflow:     tasks/{task_id}/session/dataflow_vuln_scan/ 有 .jsonl
    - webvulnverify: tasks/{task_id}/session/WebVerify/ 有 .jsonl

    k8s 部署：DATA_ROOT 直读；dev 模式：kubectl exec。
    """
    task_base = os.path.join(DATA_ROOT, project_id, "tasks", task_id)

    # 各 trace_kind 的文件特征：(trace_kind, glob_pattern, is_file_check)
    # 按优先级排列：secmate > argo > turing > dataflow > webvulnverify
    _RULES = [
        ("secmate",      os.path.join(task_base, "tools", "secmate-*", "run", ".worker-config", "projects", "*", "*.jsonl"), False),
        ("argo",         os.path.join(task_base, "session", "argo", "**", "*.jsonl"), False),
        ("turing",       os.path.join(task_base, "tools", "Turing-*", "session", "opencode", "opencode.db"), True),
        ("dataflow",     os.path.join(task_base, "session", "dataflow_vuln_scan", "**", "*.jsonl"), False),
        ("webvulnverify", os.path.join(task_base, "session", "WebVerify", "*.jsonl"), False),
    ]

    if _K8S_MODE:
        for trace_kind, pattern, is_file in _RULES:
            matches = glob.glob(pattern, recursive=not is_file)
            if matches and any(os.path.isfile(m) for m in matches):
                if is_file:
                    return trace_kind, matches[0]
                # 目录型：从匹配文件推导 source_uri
                if trace_kind == "argo":
                    return trace_kind, os.path.join(task_base, "session", "argo")
                elif trace_kind == "secmate":
                    return trace_kind, os.path.dirname(matches[0])
                elif trace_kind == "dataflow":
                    return trace_kind, os.path.join(task_base, "session", "dataflow_vuln_scan")
                elif trace_kind == "webvulnverify":
                    return trace_kind, os.path.join(task_base, "session", "WebVerify")
                return trace_kind, os.path.dirname(matches[0])
    else:
        env = dict(os.environ, MSYS_NO_PATHCONV="1")
        pod = _get_sched_pod()
        remote_base = f"{DATA_ROOT}/{project_id}/tasks/{task_id}"
        _REMOTE_RULES = [
            ("secmate",      f"{remote_base}/tools/secmate-*/run/.worker-config/projects/*/", "-name", "*.jsonl"),
            ("argo",         f"{remote_base}/session/argo/", "-name", "*.jsonl"),
            ("turing",       f"{remote_base}/tools/Turing-*/session/opencode/opencode.db", "-name", "opencode.db"),
            ("dataflow",     f"{remote_base}/session/dataflow_vuln_scan/", "-name", "*.jsonl"),
            ("webvulnverify", f"{remote_base}/session/WebVerify/", "-name", "*.jsonl"),
        ]
        for trace_kind, search_path, name_flag, name_val in _REMOTE_RULES:
            cmd = [_find_kubectl(), "-n", "secflow-ns", "exec", pod, "--",
                   "find", search_path, name_flag, name_val, "-print", "-quit"]
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=30, env=env)
            if r.stdout and r.stdout.strip():
                _found = r.stdout.strip().split("\n")[0]
                if trace_kind == "turing":
                    return trace_kind, _found
                elif trace_kind == "argo":
                    return trace_kind, f"{remote_base}/session/argo"
                elif trace_kind == "secmate":
                    return trace_kind, os.path.dirname(_found)
                elif trace_kind == "dataflow":
                    return trace_kind, f"{remote_base}/session/dataflow_vuln_scan"
                elif trace_kind == "webvulnverify":
                    return trace_kind, f"{remote_base}/session/WebVerify"
                return trace_kind, os.path.dirname(_found)
    return None


def discover_mining_trace_kind(project_id: str, task_id: str) -> str | None:
    """兼容：只返回 trace_kind。"""
    r = discover_mining_trace(project_id, task_id)
    return r[0] if r else None


def discover_verify_traces(project_id: str, task_id: str = "") -> list[dict]:
    """自动发现验证 agent 的 trace。

    按各适配器定义的绝对路径扫描：
    - cvuln_verify:  /data/files/{project_id}/tasks/{task_id}/c_vuln_verify/*.jsonl
                     （不存在时回退 /data/files/{project_id}/tasks/c_vuln_verify/*.jsonl）
    - webvulnverify: /data/files/{project_id}/tasks/{task_id}/session/WebVerify/*.jsonl

    task_id 指定挖掘 agent 的 task 目录，验证 agent session 在同一 task 目录下。
    如果 task_id 为空，扫描所有 task 目录（兼容旧调用）。

    返回: [{trace_kind, source_uri, agent_name}, ...]
    """
    out: list[dict] = []
    project_base = os.path.join(DATA_ROOT, project_id)

    if _K8S_MODE:
        # CVulnVerify: 优先任务级目录，回退项目共享目录
        vv_dir, _ = _cvuln_task_dir(project_id, task_id)
        if os.path.isdir(vv_dir) and glob.glob(os.path.join(vv_dir, "*.jsonl")):
            out.append({
                "trace_kind": "cvuln_verify",
                "source_uri": vv_dir,
                "agent_name": "CVulnVerify",
            })
        # WebVulnVerify: tasks/{task_id}/session/WebVerify/*.jsonl
        # task_id 指定挖掘 agent 的 task 目录，验证 agent session 在同一目录下。
        # 如果 task_id 为空，扫描所有 task 目录。
        tasks_dir = os.path.join(project_base, "tasks")
        if os.path.isdir(tasks_dir):
            scan_dirs = [task_id] if task_id and os.path.isdir(
                os.path.join(tasks_dir, task_id)) else sorted(os.listdir(tasks_dir))
            for tid in scan_dirs:
                wv_dir = os.path.join(tasks_dir, tid, "session", "WebVerify")
                if os.path.isdir(wv_dir) and glob.glob(os.path.join(wv_dir, "*.jsonl")):
                    out.append({
                        "trace_kind": "webvulnverify",
                        "source_uri": wv_dir,
                        "agent_name": "WebVulnVerify",
                        "source_task_id": tid,
                    })
    else:
        env = dict(os.environ, MSYS_NO_PATHCONV="1")
        pod = _get_sched_pod()
        remote_base = f"{DATA_ROOT}/{project_id}"
        # CVulnVerify：优先任务级目录，回退项目共享目录
        vv_remote = ""
        if task_id:
            candidate = f"{remote_base}/tasks/{task_id}/c_vuln_verify"
            if _kubectl_has_jsonl(pod, candidate, env):
                vv_remote = candidate
        if not vv_remote:
            shared = f"{remote_base}/tasks/c_vuln_verify"
            if _kubectl_has_jsonl(pod, shared, env):
                vv_remote = shared
        if vv_remote:
            out.append({
                "trace_kind": "cvuln_verify",
                "source_uri": vv_remote,
                "agent_name": "CVulnVerify",
            })
        # WebVulnVerify: tasks/{task_id}/session/WebVerify/*.jsonl
        # task_id 指定挖掘 agent 的 task 目录，验证 agent session 在同一目录下。
        # 如果 task_id 为空，扫描所有 task 目录。
        if task_id:
            wv_remote = f"{remote_base}/tasks/{task_id}/session/WebVerify"
            cmd = [_find_kubectl(), "-n", "secflow-ns", "exec", pod, "--",
                   "find", wv_remote, "-maxdepth", "1", "-name", "*.jsonl",
                   "-print", "-quit"]
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=30, env=env)
            if r.stdout and r.stdout.strip():
                out.append({
                    "trace_kind": "webvulnverify",
                    "source_uri": wv_remote,
                    "agent_name": "WebVulnVerify",
                    "source_task_id": task_id,
                })
        else:
            cmd = [_find_kubectl(), "-n", "secflow-ns", "exec", pod, "--",
                   "find", f"{remote_base}/tasks", "-path", "*/session/WebVerify/*.jsonl",
                   "-print"]
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=30, env=env)
            if r.stdout and r.stdout.strip():
                seen_dirs: set[str] = set()
                for line in r.stdout.strip().split("\n"):
                    wv_dir = os.path.dirname(line)
                    if wv_dir not in seen_dirs:
                        seen_dirs.add(wv_dir)
                        parts = wv_dir.split("/")
                        tid = ""
                        if "tasks" in parts:
                            idx = parts.index("tasks")
                            if idx + 1 < len(parts):
                                tid = parts[idx + 1]
                        out.append({
                            "trace_kind": "webvulnverify",
                            "source_uri": wv_dir,
                            "agent_name": "WebVulnVerify",
                            "source_task_id": tid,
                        })
    return out


def find_traces(project_id: str, task_id: str) -> list[dict]:
    """查找 trace 文件。

    k8s 部署：DATA_ROOT 直接挂载，os.path/glob 直读。
    dev 模式：kubectl exec 到 schedule pod 查找。

    除任务自身的 session/.db 外，还会读取 CVuln 验证 trace：
    优先任务级 tasks/{task_id}/c_vuln_verify/*.jsonl；
    该目录不存在时回退项目共享 tasks/c_vuln_verify/*.jsonl 并按
    漏洞 case 的 source_task.task_id 筛选。
    """
    task_base = os.path.join(DATA_ROOT, project_id, "tasks", task_id)
    out: list[dict] = []
    if _K8S_MODE:
        _scan_dir(task_base, out)
        _scan_cvuln_dir(project_id, task_id, out)
    else:
        remote_base = f"{DATA_ROOT}/{project_id}/tasks/{task_id}"
        out.extend(_kubectl_find(remote_base))
        out.extend(_kubectl_scan_cvuln_dir(project_id, task_id))
    return out


def fetch_trace_to_local(project_id: str, task_id: str, remote_path: str, local_dir: str) -> str:
    """trace 文件可直读时直接返回路径；dev 模式用 kubectl 拉到本地。

    目录（session/）→ kubectl tar 整个目录；单文件（.db/.jsonl）→ kubectl cat。
    """
    if os.path.exists(remote_path):
        return remote_path
    if _K8S_MODE:
        raise FileNotFoundError(f"trace 不可读：{remote_path}")
    # 判断是目录还是文件：有文件扩展名（.db/.jsonl）→ 文件，否则 → 目录
    import hashlib
    os.makedirs(local_dir, exist_ok=True)
    h = hashlib.md5(remote_path.encode()).hexdigest()[:8]
    env = dict(os.environ, MSYS_NO_PATHCONV="1")
    pod = _get_sched_pod()
    is_file = any(remote_path.endswith(ext) for ext in (".db", ".jsonl", ".sqlite", ".sqlite3"))
    if not is_file:
        # session 目录：kubectl gzip tar 整个目录 → 流式写临时文件 → extractall。
        # SecMate transcript 目录可能有数十 MiB；未压缩 tar 容易被 kubectl/proxy
        # 的长响应链路截断，而 JSONL 通常能被 gzip 大幅压缩。
        name = os.path.basename(remote_path.rstrip("/"))
        local = os.path.join(local_dir, f"{h}_{name}")
        if os.path.exists(local) and os.path.isdir(local):
            return local
        parent = os.path.dirname(remote_path.rstrip("/"))
        base = os.path.basename(remote_path.rstrip("/"))
        import tarfile, tempfile
        # --ignore-failed-read：跳过权限/符号链接等读不了的文件，避免 tar 流中断
        cmd = [_find_kubectl(), "-n", "secflow-ns", "exec", pod, "--",
               "tar", "czf", "-", "--ignore-failed-read", "-C", parent, base]
        env = dict(os.environ, MSYS_NO_PATHCONV="1")
        for attempt in range(2):
            tmp_tar = os.path.join(local_dir, f"{h}_tmp.tar")
            try:
                # stdout 直接写文件（不进内存），避免大目录 OOM / 截断
                with open(tmp_tar, "wb") as tmp:
                    r = subprocess.run(cmd, stdout=tmp, stderr=subprocess.PIPE,
                                       timeout=300, env=env)
                if r.returncode:
                    raise FileNotFoundError(
                        f"kubectl tar 失败（exit={r.returncode}）：{remote_path}; "
                        f"stderr={r.stderr.decode('utf-8', 'replace')}")
                if not os.path.getsize(tmp_tar):
                    raise FileNotFoundError(f"kubectl tar 失败（空输出）：{remote_path}; stderr={r.stderr.decode('utf-8','replace')}")
                with tarfile.open(tmp_tar) as tf:
                    # filter='data' 跳过符号链接等危险文件（session 目录含 .claude/skills 符号链接）
                    tf.extractall(local_dir, filter="data")
                break  # 成功
            except tarfile.ReadError as e:
                # tar 流截断 → 重试一次
                if attempt == 0:
                    print(f"[TRACE FETCH] tar 截断，重试：{remote_path}: {e}")
                    try: os.remove(tmp_tar)
                    except OSError: pass
                    continue
                raise FileNotFoundError(f"kubectl tar 截断（重试仍失败）：{remote_path}: {e}")
            finally:
                try: os.remove(tmp_tar)
                except OSError: pass
        # tar 解压后文件在 local_dir/base/，重命名为 local
        extracted = os.path.join(local_dir, base)
        if os.path.exists(extracted) and extracted != local:
            os.rename(extracted, local)
        return local
    # 单文件：kubectl exec cat（带重试，避免大文件截断）
    name = remote_path.split("/")[-1]
    local = os.path.join(local_dir, f"{h}_{name}")
    if os.path.exists(local):
        # 校验完整性：用 sqlite3 打开测试
        import sqlite3 as _sql
        _conn = None
        try:
            _conn = _sql.connect(local)
            _conn.execute("SELECT COUNT(*) FROM sqlite_master")
            _conn.close()
            return local
        except Exception:
            # 确保关闭 SQLite 连接，否则文件被锁 os.remove 会失败
            if _conn:
                try:
                    _conn.close()
                except Exception:
                    pass
            try:
                os.remove(local)  # 截断的缓存，删掉重新拉
            except OSError:
                # 文件仍被锁（前次进程残留），改用新文件名避免冲突
                import time as _time
                local = os.path.join(local_dir, f"{h}_{int(_time.time())}_{name}")
    cmd = [_find_kubectl(), "-n", "secflow-ns", "exec", pod, "--", "cat", remote_path]
    r = subprocess.run(cmd, capture_output=True, timeout=300, env=env)
    if not r.stdout:
        raise FileNotFoundError(f"kubectl cat 失败：{remote_path}")
    with open(local, "wb") as f:
        f.write(r.stdout)
    return local
