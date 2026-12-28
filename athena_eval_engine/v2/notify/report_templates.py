"""日报/周报/月报差异化模板。

三种周期回答的问题不同，正文结构也不同：

- **日报**（今日作战面）：今天新增/关闭/回归验证 + 今天要处理的清单。
  不铺开 30 天趋势，只给「今天 vs 昨天」。
- **周报**（本周收敛节奏）：本周新增/关闭/存量净变化、周环比、
  按 Agent 的欠账与本周关闭构成。
- **月报**（结构性趋势）：近 6 个月误报率/确认率/修复率走势、
  根因分布、累计收敛、数据质量与规则化建议。

所有模板复用 daily_report 的统计快照函数，保证口径一致。
"""
from __future__ import annotations

import calendar
from datetime import datetime, timedelta

from .daily_report import (
    _HIGH_FPR_RATE,
    _LOW_CONFIRM_RATE,
    _confirmation_snapshot,
    _fix_rate_snapshot,
    _fmt_local,
    _leader_window_stats,
    _parse_dt,
    _pct,
    _pct_diff,
    _span,
    _task_confirmation_stats,
    get_env_name,
)
from ..core.agents import AGENT_SHORT_LABELS
from ..core.causal_levels import CAUSE_LABELS
from ..infra.db_utils import db_query as _db_query
from ..infra.log_util import log

_CLOSED_LABELS = (("passed", "回归通过"),
                  ("no_regression", "无回归关单"),
                  ("unattributable", "无法归因"))


def _header(period_label: str, since: datetime, until: datetime) -> list[str]:
    env = get_env_name()
    env_prefix = f"【{env}】" if env else ""
    return [
        _span(f"🧪 {env_prefix}奇美拉测评{period_label}",
              color="#2563eb", bold=True, size=16),
        f"🕒 统计窗口：{_fmt_local(since)} ~ {_fmt_local(until)}",
    ]


def _closed_detail(by_status: dict | None) -> str:
    by_status = by_status or {}
    return " · ".join(
        f"{label} {int(by_status.get(key) or 0)} 条"
        for key, label in _CLOSED_LABELS
        if int(by_status.get(key) or 0))


def _agent_open_dist(open_by_agent: dict | None, top: int = 4) -> str:
    dist = open_by_agent or {}
    if not dist:
        return ""
    items = sorted(dist.items(), key=lambda x: -x[1])
    segs = [f"{AGENT_SHORT_LABELS.get(a, a)} {n} 个" for a, n in items[:top]]
    more = f" 等 {len(items)} 项" if len(items) > top else ""
    return " · ".join(segs) + more


def _focus_task_lines(as_of: datetime) -> list[str]:
    """近 30 天需人工确认/高误报任务（待办清单）。"""
    tasks = _task_confirmation_stats(as_of=as_of)
    if not tasks:
        return []
    lines: list[str] = []
    low = [t for t in tasks if t["rate"] < _LOW_CONFIRM_RATE]
    if low:
        lines.append(
            f"🟡 确认率低于 {_pct(_LOW_CONFIRM_RATE)} 的任务："
            f"{_span(len(low), color='#d97706', bold=True)} 个")
    high = [t for t in tasks
            if t.get("fpr") is not None and t["fpr"] > _HIGH_FPR_RATE]
    if high:
        high.sort(key=lambda t: -(t["fpr"] or 0))
        parts = [f"{t['task_name']} {_span(_pct(t['fpr']), color='#dc2626', bold=True)}"
                 for t in high[:5]]
        more = f" 等 {len(high)} 个" if len(high) > 5 else ""
        lines.append(
            f"🚨 误报率高于 {_pct(_HIGH_FPR_RATE)} 的任务："
            + "、".join(parts) + more)
    return lines


def _net_text(new_total: int, closed_total: int) -> str:
    net = new_total - closed_total
    if net > 0:
        return f"未关闭存量增加 {net} 条"
    if net < 0:
        return f"未关闭存量减少 {abs(net)} 条"
    return "未关闭存量持平"


def _invalid_in_window(since: datetime, until: datetime) -> int:
    def _do(cur):
        try:
            cur.execute(
                "SELECT COUNT(*) FROM dts_issue WHERE status='invalid' "
                "AND invalidated_at >= %s AND invalidated_at <= %s",
                (since, until))
            return int(cur.fetchone()[0] or 0)
        except Exception as e:
            log("REPORT", f"失效统计失败: {e}")
            return 0
    return _db_query(_do)


def _task_aggregate(since: datetime, until: datetime) -> dict:
    """平台任务盘子：项目数/任务数/漏洞总数/确认漏洞/非漏洞/误报 + 误报率。

    口径：task_finished_at 落在窗口内、vuln_total > 0 的平台任务。
    误报率 = 确认误报 /（确认漏洞 + 确认误报），与平台页面一致。
    """
    def _do(cur):
        try:
            # task_finished_at 是带 +08:00 的 VARCHAR，不能直接和 DATETIME
            # 做 SQL 比较（字符串比较会忽略时间部分），统一在 Python 侧解析。
            cur.execute(
                "SELECT project_id, task_id, vuln_total, "
                "       confirmed_vulnerable, confirmed_not_vulnerable, "
                "       confirmed_fp, task_finished_at "
                "FROM project_task_summary WHERE task_id != ''")
            return cur.fetchall()
        except Exception as e:
            log("REPORT", f"任务盘子统计失败: {e}")
            return []
    projects: set[str] = set()
    tasks: set[str] = set()
    agg = {"vuln_total": 0, "confirmed_vulnerable": 0,
           "confirmed_not_vulnerable": 0, "confirmed_fp": 0}
    for pid, tid, total, vuln, nonvuln, fp, finished in _db_query(_do):
        if int(total or 0) <= 0:
            continue
        # 项目纳入口径：发现问题数 > 0 且人工确认数 > 0
        if (int(vuln or 0) + int(nonvuln or 0) + int(fp or 0)) <= 0:
            continue
        try:
            fin = _parse_dt(finished)
        except (TypeError, ValueError):
            fin = None
        if fin is None or fin < since or fin > until:
            continue
        if pid:
            projects.add(str(pid))
        if tid:
            tasks.add(str(tid))
        agg["vuln_total"] += int(total or 0)
        agg["confirmed_vulnerable"] += int(vuln or 0)
        agg["confirmed_not_vulnerable"] += int(nonvuln or 0)
        agg["confirmed_fp"] += int(fp or 0)
    agg["projects"] = len(projects)
    agg["tasks"] = len(tasks)
    tp = int(agg.get("confirmed_vulnerable") or 0)
    nv = int(agg.get("confirmed_not_vulnerable") or 0)
    fp = int(agg.get("confirmed_fp") or 0)
    total = int(agg.get("vuln_total") or 0)
    # 人工确认率 =（确认漏洞 + 确认非漏洞 + 确认误报）/ 漏洞总数
    agg["confirmed"] = tp + nv + fp
    agg["confirm_rate"] = (agg["confirmed"] / total) if total > 0 else None
    agg["fpr"] = (fp / (tp + fp)) if (tp + fp) > 0 else None
    return agg


def _cause_distribution(since: datetime, until: datetime,
                        top: int = 6) -> list[tuple[str, int]]:
    def _do(cur):
        try:
            cur.execute(
                "SELECT cause_code, COUNT(*) FROM dts_issue "
                "WHERE created_at >= %s AND created_at <= %s "
                "GROUP BY cause_code ORDER BY COUNT(*) DESC",
                (since, until))
            return [(str(c or ""), int(n or 0)) for c, n in cur.fetchall()]
        except Exception as e:
            log("REPORT", f"根因分布统计失败: {e}")
            return []
    return _db_query(_do)[:top]


def _month_window(year: int, month: int) -> tuple[datetime, datetime]:
    start_local = datetime(year, month, 1)
    _, days = calendar.monthrange(year, month)
    end_local = start_local + timedelta(days=days)
    # 终点 = 最后一天 23:59:59（含）
    return (start_local - timedelta(hours=8),
            end_local - timedelta(hours=8) - timedelta(microseconds=1))


def _monthly_trend(until: datetime, months: int = 6) -> list[dict]:
    """近 N 个完整月的走势（误报率/确认率/修复率/新增/关闭）。"""
    local = until + timedelta(hours=8)
    # until 是报告窗口终点（最后一天 23:59:59），从该月往前取 N 个月
    year, month = local.year, local.month
    rows: list[dict] = []
    for _ in range(months):
        ws, we = _month_window(year, month)
        st = _leader_window_stats(ws, we)
        # 误报率/确认率按自然月统计（与报表看板 KPI 同口径）
        conf = _confirmation_snapshot(since=ws, until=we)
        fix = _fix_rate_snapshot(as_of=we)
        rows.append({
            "label": f"{year}-{month:02d}",
            "fpr": conf.get("fpr"),
            "confirm": conf.get("rate"),
            "fix": fix.get("rate"),
            "new": int(st.get("new_fp") or 0) + int(st.get("new_fn") or 0),
            "closed": int(st.get("closed_total") or 0),
        })
        month -= 1
        if month == 0:
            year, month = year - 1, 12
    rows.reverse()
    return rows


# ── 日报 ────────────────────────────────────────────────────────────
def render_daily_text(since: datetime, until: datetime, public_url: str,
                      prev_as_of: datetime | None = None) -> str:
    """日报：今日作战面——今天新增/关闭/回归 + 今天要处理什么。"""
    st = _leader_window_stats(since, until)
    prev_st = (_leader_window_stats(prev_as_of, since)
               if prev_as_of else {})
    lines = _header("日报", since, until)

    new_total = int(st.get("new_fp") or 0) + int(st.get("new_fn") or 0)
    prev_new = (int(prev_st.get("new_fp") or 0)
                + int(prev_st.get("new_fn") or 0)) if prev_st else None
    delta = ""
    if prev_new is not None:
        diff = new_total - prev_new
        if diff > 0:
            delta = f"（较昨日 +{diff}）"
        elif diff < 0:
            delta = f"（较昨日 {diff}）"
        else:
            delta = "（较昨日持平）"
    lines.append(
        f"📥 今日新增问题单：{_span(new_total, color='#dc2626', bold=True)} 条"
        f"（误报 {int(st.get('new_fp') or 0)} / 漏报 {int(st.get('new_fn') or 0)}）"
        f"{delta}")

    closed = int(st.get("closed_total") or 0)
    detail = _closed_detail(st.get("closed_by_status"))
    lines.append(
        f"🛠 今日关闭：{_span(closed, color='#16a34a', bold=True)} 条"
        + (f"（{detail}）" if detail else ""))
    lines.append(f"📦 今日净变化：{_net_text(new_total, closed)}")

    verified = int(st.get("reg_passed") or 0) + int(st.get("reg_failed") or 0)
    if verified:
        lines.append(
            f"🔄 今日回归验证：通过 {int(st.get('reg_passed') or 0)} / "
            f"不通过 {int(st.get('reg_failed') or 0)}"
            f"（通过率 {_pct(int(st.get('reg_passed') or 0) / verified)}）")

    # 今日重点：按今日窗口统计
    cur = _confirmation_snapshot(since=since, until=until)
    prev = (_confirmation_snapshot(since=prev_as_of,
                                   until=since - timedelta(microseconds=1))
            if prev_as_of else {})
    fix = _fix_rate_snapshot(as_of=until)
    prev_fix = _fix_rate_snapshot(as_of=prev_as_of) if prev_as_of else {}
    lines.append(
        f"📉 奇美拉平台误报率（今日）：{_pct(cur.get('fpr'))}"
        f"{_pct_diff(cur.get('fpr'), prev.get('fpr'))}")
    lines.append(
        f"📊 人工确认率（今日）：{_pct(cur.get('rate'))}"
        f"{_pct_diff(cur.get('rate'), prev.get('rate'))}")
    lines.append(
        f"📈 问题修复率：{_pct(fix.get('rate'))}"
        f"{_pct_diff(fix.get('rate'), prev_fix.get('rate'))}"
        f"（已关闭 {fix.get('closed', 0)} / 问题单 {fix.get('total', 0)}）")

    lines += _focus_task_lines(until)

    invalid = _invalid_in_window(since, until)
    unattr = int((st.get("closed_by_status") or {}).get("unattributable") or 0)
    if invalid or unattr:
        parts = []
        if unattr:
            parts.append(f"新增无法归因 {unattr} 条")
        if invalid:
            parts.append(f"新增失效 {invalid} 条")
        lines.append("⚠️ 今日异常：" + " · ".join(parts))

    lines.append(f"🔗 {public_url}/reports")
    return "\n".join(lines)


# ── 周报 ────────────────────────────────────────────────────────────
def render_weekly_text(since: datetime, until: datetime, public_url: str,
                       prev_as_of: datetime | None = None) -> str:
    """周报：本周收敛节奏——净变化、周环比、按 Agent 的欠账。"""
    st = _leader_window_stats(since, until)
    prev_st = _leader_window_stats(since - timedelta(days=7), since)
    lines = _header("周报", since, until)

    new_total = int(st.get("new_fp") or 0) + int(st.get("new_fn") or 0)
    prev_new = int(prev_st.get("new_fp") or 0) + int(prev_st.get("new_fn") or 0)
    closed = int(st.get("closed_total") or 0)
    prev_closed = int(prev_st.get("closed_total") or 0)
    lines.append(
        f"📊 本周收敛：新增 {_span(new_total, color='#dc2626', bold=True)} 条"
        f"（上周 {prev_new}） · 关闭 {_span(closed, color='#16a34a', bold=True)} 条"
        f"（上周 {prev_closed}）")
    lines.append(f"📦 存量变化：{_net_text(new_total, closed)}")
    detail = _closed_detail(st.get("closed_by_status"))
    if detail:
        lines.append(f"✅ 本周关闭构成：{detail}")

    verified = int(st.get("reg_passed") or 0) + int(st.get("reg_failed") or 0)
    if verified:
        lines.append(
            f"🔄 本周回归验证：通过 {int(st.get('reg_passed') or 0)} / "
            f"不通过 {int(st.get('reg_failed') or 0)}"
            f"（通过率 {_pct(int(st.get('reg_passed') or 0) / verified)}）")

    cur = _confirmation_snapshot(since=since, until=until)
    prev = _confirmation_snapshot(
        since=since - timedelta(days=7),
        until=since - timedelta(microseconds=1))
    fix = _fix_rate_snapshot(as_of=until)
    prev_fix = _fix_rate_snapshot(as_of=since)
    lines.append(
        f"📉 奇美拉平台误报率（本周）：{_pct(cur.get('fpr'))}"
        f"{_pct_diff(cur.get('fpr'), prev.get('fpr'))}")
    lines.append(
        f"📊 人工确认率（本周）：{_pct(cur.get('rate'))}"
        f"{_pct_diff(cur.get('rate'), prev.get('rate'))}")
    lines.append(
        f"📈 问题修复率：{_pct(fix.get('rate'))}"
        f"{_pct_diff(fix.get('rate'), prev_fix.get('rate'))}"
        f"（已关闭 {fix.get('closed', 0)} / 问题单 {fix.get('total', 0)}）")

    projects = int(st.get("eval_projects") or 0)
    evals = int(st.get("evals") or 0)
    if projects or evals:
        lines.append(f"🏗 本周测评：完成评测 {evals} 个，覆盖项目 {projects} 个")

    dist = _agent_open_dist(st.get("open_by_agent"))
    if dist:
        lines.append(f"👥 当前未关闭问题单：{dist}")

    lines += _focus_task_lines(until)
    lines.append(f"🔗 {public_url}/reports")
    return "\n".join(lines)


# ── 月报 ────────────────────────────────────────────────────────────
def render_monthly_text(since: datetime, until: datetime, public_url: str,
                        prev_as_of: datetime | None = None) -> str:
    """月报：结构性趋势——近 6 月走势、根因分布、累计收敛、数据质量。"""
    st = _leader_window_stats(since, until)
    lines = _header("月报", since, until)

    # 平台任务盘子（与平台页面同口径：窗口内结束、vuln_total>0 的任务）
    agg = _task_aggregate(since, until)
    if agg.get("tasks"):
        lines.append(
            f"📋 平台任务盘子（按任务结束时间）：项目数 {agg['projects']} · "
            f"任务数 {agg['tasks']} · 漏洞总数 {agg['vuln_total']}")
        lines.append(
            f"   确认漏洞 {agg['confirmed_vulnerable']} · "
            f"确认非误报 {agg['confirmed_not_vulnerable']} · "
            f"确认误报 {agg['confirmed_fp']}")
        lines.append(
            f"   人工确认率："
            f"{_span(_pct(agg.get('confirm_rate')), color='#16a34a', bold=True)}"
            f"（已确认 {agg['confirmed']} / 漏洞总数 {agg['vuln_total']}）")
        lines.append(
            f"   误报率 FP/(TP+FP)："
            f"{_span(_pct(agg.get('fpr')), color='#16a34a', bold=True)}")

    new_total = int(st.get("new_fp") or 0) + int(st.get("new_fn") or 0)
    closed = int(st.get("closed_total") or 0)
    lines.append(
        f"📊 本月：新增 {new_total} 条 · 关闭 {closed} 条 · "
        f"{_net_text(new_total, closed)}")

    # 近 6 个月走势（一行一个月，领导看趋势）
    trend = _monthly_trend(until, months=6)
    if trend:
        lines.append("📈 近 6 个月走势（误报率 / 确认率 / 修复率 / 新增→关闭）：")
        for row in trend:
            lines.append(
                f"   {row['label']}：{_pct(row['fpr'])} / {_pct(row['confirm'])} / "
                f"{_pct(row['fix'])} / {row['new']}→{row['closed']}")

    # 本月误报率/确认率按自然月统计（与报表看板 KPI 同口径）
    cur = _confirmation_snapshot(since=since, until=until)
    local = until + timedelta(hours=8)
    py, pm = (local.year - 1, 12) if local.month == 1 else (local.year,
                                                           local.month - 1)
    pws, pwe = _month_window(py, pm)
    prev = _confirmation_snapshot(since=pws, until=pwe)
    fix = _fix_rate_snapshot(as_of=until)
    prev_fix = _fix_rate_snapshot(as_of=prev_as_of) if prev_as_of else {}
    lines.append(
        f"📉 本月误报率：{_pct(cur.get('fpr'))}"
        f"{_pct_diff(cur.get('fpr'), prev.get('fpr'))}")
    lines.append(
        f"📊 本月确认率：{_pct(cur.get('rate'))}"
        f"{_pct_diff(cur.get('rate'), prev.get('rate'))}")
    lines.append(
        f"📈 问题修复率：{_pct(fix.get('rate'))}"
        f"{_pct_diff(fix.get('rate'), prev_fix.get('rate'))}"
        f"（已关闭 {fix.get('closed', 0)} / 问题单 {fix.get('total', 0)}）")

    # 根因分布（本月新增问题单）
    causes = _cause_distribution(since, until)
    if causes:
        parts = [f"{CAUSE_LABELS.get(c, c or '未标注')} {n} 条"
                 for c, n in causes if n]
        if parts:
            lines.append("🧠 本月根因分布：" + " · ".join(parts))

    # 按 Agent 的长期欠账
    dist = _agent_open_dist(st.get("open_by_agent"), top=6)
    if dist:
        lines.append(f"👥 当前未关闭问题单：{dist}")

    # 累计收敛
    cum = st.get("closed_cum_by_status") or {}
    cum_total = sum(int(n or 0) for n in cum.values())
    if cum_total:
        cum_detail = _closed_detail(cum)
        lines.append(
            f"📦 历史累计已关闭 {cum_total} 条"
            + (f"（{cum_detail}）" if cum_detail else ""))

    # 数据质量：失效（标注翻转/移出基线）
    invalid = _invalid_in_window(since, until)
    if invalid:
        lines.append(f"🧹 本月失效 {invalid} 条（标注翻转/移出基线，不占问题数量）")

    # 规则化建议（只基于本期数据，不猜）
    suggestions: list[str] = []
    if cur.get("fpr") is not None and prev.get("fpr") is not None:
        if cur["fpr"] - prev["fpr"] > 0.05:
            suggestions.append("误报率上升，优先复核高误报任务")
    if fix.get("rate") is not None and prev_fix.get("rate") is not None:
        if fix["rate"] < prev_fix["rate"]:
            suggestions.append("修复率下降，关注存量增长与回归验证积压")
    if new_total > closed:
        suggestions.append("本月新增大于关闭，存量在扩大")
    if suggestions:
        lines.append("💡 建议：" + "；".join(suggestions))

    lines.append(f"🔗 {public_url}/reports")
    return "\n".join(lines)


def render_period_text(period_type: str, since: datetime, until: datetime,
                       public_url: str,
                       prev_as_of: datetime | None = None) -> str:
    """按周期类型选择差异化模板。"""
    if period_type == "daily":
        return render_daily_text(since, until, public_url, prev_as_of)
    if period_type == "monthly":
        return render_monthly_text(since, until, public_url, prev_as_of)
    return render_weekly_text(since, until, public_url, prev_as_of)
