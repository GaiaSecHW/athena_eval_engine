"""报表看板的问题趋势分析（部门 + 项目 + 月）。

统计口径（用户定稿，按项目判断）：
- 项目必须有任务（无任务的占位行不展示）；
- 项目汇总发现问题数 `vuln_total > 0`；
- 且项目汇总人工确认数 > 0（确认漏洞 + 确认非漏洞 + 确认误报）；
- 以上任一不满足，整个项目不展示。
- 指标累计仍只算「发现问题 > 0 且人工确认数 > 0」的任务，
  避免零产出任务稀释平均值。

展示维度：**部门（首层）+ 项目 + 时间（月）**，指标：
- 误报率 = 确认误报 /（确认漏洞 + 确认误报）；
- 平均每任务漏洞数量 = 漏洞总数 / 任务数（版本数）；
- 平均每任务确认漏洞数 = 确认漏洞数 / 任务数（辅助列）。

`task_finished_at` 是带 +08:00 的 VARCHAR，统一在 Python 侧解析成
北京时间后再分月。
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

from .daily_report import _parse_dt
from ..infra.db_utils import db_query as _db_query
from ..infra.log_util import log
from ...config_loader import HIS_REGION

_DEFAULT_MONTHS = 6
_DEFAULT_TOP = 20
_PATH_SEP = re.compile(r"\s*/\s*")


def _first_level_dept(department_name, department_path) -> str:
    """部门只取首层：优先用部门树路径的首段，缺失时退回部门名。"""
    text = str(department_path or "").strip()
    if text:
        parts = [p for p in _PATH_SEP.split(text) if p.strip()]
        if parts:
            return parts[0].strip()
    return str(department_name or "").strip() or "未标注部门"


def _month_keys(months: int) -> list[str]:
    """近 N 个完整月（不含当前月），按时间正序。"""
    local = datetime.now(timezone(timedelta(hours=8)))
    year, month = local.year, local.month
    month -= 1
    if month == 0:
        year, month = year - 1, 12
    keys: list[str] = []
    for _ in range(months):
        keys.append(f"{year:04d}-{month:02d}")
        month -= 1
        if month == 0:
            year, month = year - 1, 12
    keys.reverse()
    return keys


def build_issue_trends(months: int = _DEFAULT_MONTHS,
                       top: int = _DEFAULT_TOP,
                       department: str = "",
                       page: int = 1,
                       source: str = "platform") -> dict:
    """构建「部门 + 项目 + 月」维度的问题趋势。

    ``department`` 按首层部门名过滤；为空时返回全部部门。
    返回 ``rows``（每行一个部门+项目+月），按部门/项目/月份排序。
    ``top`` 为每页项目数；项目按窗口内漏洞总量降序分页（部门过滤后排序）。
    ``page`` 为页码（从 1 开始）。
    """
    months = max(1, min(int(months or _DEFAULT_MONTHS), 12))
    top = max(1, min(int(top or _DEFAULT_TOP), 100))
    page = max(1, int(page or 1))
    month_keys = _month_keys(months)
    month_set = set(month_keys)

    is_his = str(source or "platform").strip().lower() == "his"

    def _do(cur):
        try:
            if is_his:
                cur.execute(
                    "SELECT 'HIS 源' AS department_name, '' AS path, "
                    "       project_id, project_name, task_id, vuln_total, "
                    "       confirmed_vulnerable, confirmed_not_vulnerable, "
                    "       confirmed_fp, finished_at "
                    "FROM his_task_summary "
                    "WHERE task_id != '' AND region = %s",
                    ((HIS_REGION or "").strip().lower(),))
            else:
                cur.execute(
                    "SELECT pts.department_name, od.path, pts.project_id, "
                    "       pts.project_name, pts.task_id, pts.vuln_total, "
                    "       pts.confirmed_vulnerable, "
                    "       pts.confirmed_not_vulnerable, pts.confirmed_fp, "
                    "       pts.task_finished_at "
                    "FROM project_task_summary pts "
                    "LEFT JOIN org_department od ON od.id = pts.department_id "
                    "WHERE pts.task_id != ''")
            return cur.fetchall()
        except Exception as e:
            log("REPORT", f"问题趋势统计失败: {e}")
            return []

    # 先按「部门 + 项目 + 月」收集窗口内的任务行（不做单任务过滤）
    dept_filter = str(department or "").strip()
    dept_filter_key = "" if is_his else re.sub(r"\s+", "", dept_filter)
    departments: set[str] = {"HIS 源"} if is_his else set()
    task_rows: list[tuple] = []
    for (dept, dept_path, pid, pname, tid, total, vuln, nonvuln, fp,
         finished) in _db_query(_do):
        try:
            total_i = int(total or 0)
        except (TypeError, ValueError):
            continue
        if not pid:
            continue
        try:
            fin = _parse_dt(finished)
        except (TypeError, ValueError):
            fin = None
        if fin is None:
            continue
        mkey = (fin + timedelta(hours=8)).strftime("%Y-%m")
        if mkey not in month_set:
            continue
        dept_name = _first_level_dept(dept, dept_path)
        departments.add(dept_name)
        if dept_filter_key and re.sub(r"\s+", "", dept_name) != dept_filter_key:
            continue
        task_rows.append((
            dept_name, str(pid), pname or str(pid), str(tid or ""),
            total_i, int(vuln or 0), int(nonvuln or 0), int(fp or 0), mkey))

    # 项目级口径：项目必须有任务；且项目汇总「发现问题 > 0」「人工确认数 > 0」。
    # 只要项目内所有任务都没有发现问题、或人工确认为 0，整个项目不展示。
    project_agg: dict[str, dict] = {}
    for dept_name, pid, pname, tid, total_i, tp, nv, fp_i, mkey in task_rows:
        agg = project_agg.setdefault(
            pid, {"tasks": set(), "vuln": 0, "confirmed": 0})
        if tid:
            agg["tasks"].add(tid)
        agg["vuln"] += total_i
        agg["confirmed"] += tp + nv + fp_i
    eligible = {pid for pid, agg in project_agg.items()
                if agg["tasks"] and agg["vuln"] > 0 and agg["confirmed"] > 0}

    # (dept, project_id, month) -> {name, tasks:set, vuln, tp, fp, confirmed}
    cells: dict[tuple[str, str, str], dict] = {}
    project_vuln: dict[str, int] = {}
    for dept_name, pid, pname, tid, total_i, tp, nv, fp_i, mkey in task_rows:
        if pid not in eligible:
            continue
        # 指标口径：只累计「发现问题 > 0 且人工确认数 > 0」的任务，
        # 避免零产出任务稀释平均每任务漏洞数。
        if total_i <= 0 or (tp + nv + fp_i) <= 0:
            continue
        key = (dept_name, pid, mkey)
        cell = cells.setdefault(
            key, {"project_name": pname, "tasks": set(),
                  "vuln": 0, "tp": 0, "fp": 0, "confirmed": 0})
        if tid:
            cell["tasks"].add(tid)
        cell["vuln"] += total_i
        cell["tp"] += tp
        cell["fp"] += fp_i
        cell["confirmed"] += tp + nv + fp_i
    for pid, agg in project_agg.items():
        if pid in eligible:
            project_vuln[pid] = int(agg["vuln"])

    ranked = sorted(project_vuln.items(), key=lambda x: -x[1])
    total_projects = len(ranked)
    pages = (total_projects + top - 1) // top
    if pages and page > pages:
        page = pages
    start = (page - 1) * top
    top_pids = {pid for pid, _ in ranked[start:start + top]}

    rows: list[dict] = []
    for (dept, pid, mkey), cell in cells.items():
        if pid not in top_pids:
            continue
        tasks = len(cell["tasks"])
        den = cell["tp"] + cell["fp"]
        rows.append({
            "department_name": dept,
            "project_id": pid,
            "project_name": cell["project_name"],
            "month": mkey,
            "fpr": (cell["fp"] / den) if den > 0 else None,
            "avg_vuln_per_task": (cell["vuln"] / tasks) if tasks else None,
            "avg_confirmed_vuln_per_task":
                (cell["tp"] / tasks) if tasks else None,
            "task_count": tasks,
            "vuln_total": cell["vuln"],
            "confirmed_total": cell["confirmed"],
        })
    rows.sort(key=lambda r: (r["department_name"], r["project_name"],
                             r["month"]))
    return {"months": month_keys, "rows": rows,
            "source": "his" if is_his else "platform",
            "departments": sorted(departments),
            "department": dept_filter,
            "page": page, "page_size": top, "pages": pages,
            "total_projects": total_projects,
            "project_count": len(top_pids)}
