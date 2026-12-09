"""定期报告定时发送（eval 服务端）。

x 报 = 日报/周报/月报（周期可配置，notify_report_period），按配置时间
（默认 09:00，Asia/Shanghai，回退旧 notify_daily_time）构建全 owner 汇总
的单条消息，通过小鲁班发到该周期单独配置的接收群。
发送成功后写 notification_log（通道 xiaoluban-report，owner=__combined__）。

单 worker 部署（Dockerfile --workers 1），进程内 _report_try_date 防重复
（每天只尝试一次）；周期级去重按 last_sent_at 跨重启兜底。
"""
from __future__ import annotations

import json
import re
import threading
import time
from datetime import date, datetime, time as dt_time, timedelta, timezone

from . import xiaoluban
from .daily_report import (
    _CHANNEL,
    _CHANNEL_REPORT,
    _parse_dt,
    build_reports,
    content_hash,
    get_public_url,
    last_sent_at,
    record_send,
    render_leader_text,
    render_text,
)
from ..infra.db_utils import db_query as _db_query
from ..infra.log_util import log

_DAILY_TIME_DEFAULT = "09:00"
_TIME_RE = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")

_last_run_date: str | None = None   # 兼容保留（旧日报机制已并入 x 报）
_report_try_date: str | None = None
_snapshot_try_date: str | None = None  # 报表快照：每天只自动生成一次
_lock = threading.Lock()
_running = False
_run_guard = threading.Lock()

_DAILY_TIME_CACHE_SECONDS = 60.0


def _now_local() -> datetime:
    return datetime.now(timezone(timedelta(hours=8)))


# ── 定期报告配置（notify_report_period / time / weekday / mday / receiver_*）──
# 周期可配置：daily（每天）/ weekly（每周）/ monthly（每月）。
# weekday 用 ISO 星期（1=周一…7=周日）；mday 用月中日期（1-31，
# 超过当月天数按当月最后一天算）。
# 每种周期单独配置接收群（notify_report_receiver_daily/weekly/monthly）：
# x 报为单消息模式——全 owner 汇总一条，发到当前周期的接收群。
_REPORT_PERIODS = ("daily", "weekly", "monthly")
_REPORT_DEFAULTS = {"period": "weekly", "time": _DAILY_TIME_DEFAULT,
                    "weekday": 1, "mday": 1}
_REPORT_OWNER_KEY = "__combined__"
_report_config_cache: tuple[float, dict] | None = None


def get_report_config() -> dict:
    """读取定期报告配置，60s 缓存。

    返回 {"period": daily/weekly/monthly, "time": "HH:MM",
          "weekday": 1-7, "mday": 1-31,
          "receivers": {"daily": "", "weekly": "", "monthly": ""}}；
    默认每周一 09:00，接收群默认未配置（未配置则不发送）。
    """
    global _report_config_cache
    now = time.monotonic()
    if (_report_config_cache
            and now - _report_config_cache[0] < _DAILY_TIME_CACHE_SECONDS):
        return dict(_report_config_cache[1])

    def _do(cur):
        cur.execute(
            "SELECT config_key, config_value FROM system_config "
            "WHERE config_key IN ('notify_report_period', "
            "'notify_report_time', 'notify_daily_time', "
            "'notify_report_weekday', "
            "'notify_report_mday', 'notify_report_receiver_daily', "
            "'notify_report_receiver_weekly', "
            "'notify_report_receiver_monthly')")
        return {k: v for k, v in cur.fetchall()}

    cfg = _db_query(_do) or {}
    period = str(cfg.get("notify_report_period")
                 or _REPORT_DEFAULTS["period"]).strip().lower()
    if period not in _REPORT_PERIODS:
        period = _REPORT_DEFAULTS["period"]
    # 时间回退链：notify_report_time → notify_daily_time（旧日报配置兼容
    # 迁移——日报就是 period=daily 的 x 报，旧的发送时间继续生效）
    time_value = str(cfg.get("notify_report_time")
                     or cfg.get("notify_daily_time")
                     or _REPORT_DEFAULTS["time"]).strip()
    if not _TIME_RE.match(time_value):
        time_value = _REPORT_DEFAULTS["time"]

    def _int_or(key: str, default: int, lo: int, hi: int) -> int:
        try:
            v = int(cfg.get(key) or default)
        except (TypeError, ValueError):
            v = default
        return v if lo <= v <= hi else default

    weekday = _int_or("notify_report_weekday", 1, 1, 7)
    mday = _int_or("notify_report_mday", 1, 1, 31)
    receivers = {p: str(cfg.get(f"notify_report_receiver_{p}") or "").strip()
                 for p in _REPORT_PERIODS}
    result = {"period": period, "time": time_value,
              "weekday": weekday, "mday": mday, "receivers": receivers}
    _report_config_cache = (now, dict(result))
    return result


_workday_cache: tuple[float, set[str], set[str]] | None = None
_WORKDAY_CACHE_SECONDS = 60.0


def get_workday_config() -> tuple[set[str], set[str]]:
    """返回 (节假日集合, 调休上班集合)，日期格式 YYYY-MM-DD。"""
    global _workday_cache
    now = time.monotonic()
    if (_workday_cache
            and now - _workday_cache[0] < _WORKDAY_CACHE_SECONDS):
        return _workday_cache[1], _workday_cache[2]

    def _do(cur):
        cur.execute("SELECT calendar_date, day_type FROM notify_calendar")
        return cur.fetchall()

    holidays: set[str] = set()
    workdays: set[str] = set()
    for calendar_date, day_type in _db_query(_do):
        key = (calendar_date.strftime("%Y-%m-%d")
               if hasattr(calendar_date, "strftime") else str(calendar_date))
        if day_type == "workday":
            workdays.add(key)
        elif day_type == "holiday":
            holidays.add(key)
    holidays -= workdays
    _workday_cache = (now, holidays, workdays)
    return holidays, workdays


def invalidate_caches() -> None:
    """配置修改后立即失效，下一次循环生效。"""
    global _workday_cache, _report_config_cache
    _workday_cache = None
    _report_config_cache = None
    _workday_cache = None


def is_workday(d: date | None = None) -> bool:
    """默认周一到周五；节假日排除，调休上班的周末算工作日。"""
    d = d or _now_local().date()
    holidays, workdays = get_workday_config()
    key = d.strftime("%Y-%m-%d")
    if key in workdays:
        return True
    if key in holidays:
        return False
    return d.weekday() < 5


def _week_start_utc() -> datetime:
    """本周一 00:00（Asia/Shanghai）对应的 UTC naive 时间。"""
    local = _now_local()
    monday = local.date() - timedelta(days=local.date().weekday())
    week_start_local = datetime.combine(monday, dt_time(0, 0))
    return week_start_local - timedelta(hours=8)


def _period_start_utc(period: str) -> datetime:
    """当前周期起点（Asia/Shanghai → UTC）——定期报告的去重锚点。

    本周期已发送过则跳过（一周/一月只发一次）。注意：周报/月报的
    **统计窗口**不是本起点（周期起点当天发送会只剩当天几小时），
    而是上一个完整周期——窗口推导在 run_report 内单独计算。

    日报（daily）窗口=当天 00:00，**向前跨越连续非工作日**——周末/
    节假日不发日报，其数据在下一个工作日的日报中体现（周一窗口=
    周六 00:00 起，覆盖整个周末），不丢通知也不依赖增量窗口。
    """
    local = _now_local()
    if period == "daily":
        d = local.date()
        # 向前跨过连续非工作日（含周末/节假日），最多回看 60 天防死循环
        for _ in range(60):
            if is_workday(d - timedelta(days=1)):
                break
            d = d - timedelta(days=1)
        start_local = datetime.combine(d, dt_time(0, 0))
    elif period == "monthly":
        start_local = datetime.combine(local.date().replace(day=1), dt_time(0, 0))
    else:
        monday = local.date() - timedelta(days=local.date().weekday())
        start_local = datetime.combine(monday, dt_time(0, 0))
    return start_local - timedelta(hours=8)


def _period_label(period: str) -> str:
    return {"daily": "日报", "weekly": "周报", "monthly": "月报"}.get(
        period, "周报")


def _report_due_today(now: datetime, config: dict) -> bool:
    """今天是否到达定期报告的触发日（含）。

    - daily：每天；
    - weekly：ISO 星期 >= 配置 weekday；
    - monthly：日期 >= 配置 mday（mday 超过当月天数时按当月最后一天）。
    """
    period = config.get("period", "weekly")
    if period == "daily":
        return True
    if period == "weekly":
        return now.isoweekday() >= int(config.get("weekday", 1))
    # monthly
    mday = int(config.get("mday", 1))
    import calendar
    _, days_in_month = calendar.monthrange(now.year, now.month)
    effective = min(mday, days_in_month)
    return now.day >= effective


def _is_empty(report: dict) -> bool:
    """所有指标都是 0/NA 且没有新增问题单时，当天不发送。

    未关闭问题单只做附带展示，不作为是否发送的判定条件。
    """
    if report.get("owner_kind") == "agent":
        ev = report.get("evaluations") or {}
        if int(ev.get("failed") or 0) > 0:
            return False
        if report.get("new_issues"):
            return False
        for key in ("tp", "fp", "fn", "tn"):
            if int(ev.get(key) or 0) > 0:
                return False
        for key in ("fpr", "precision"):
            value = ev.get(key)
            if value is not None and float(value) != 0:
                return False
        return True
    totals = report.get("totals") or {}
    return int(totals.get("new") or 0) == 0


def is_running() -> bool:
    return _running


def _send_owner_reports(force: bool, owner_key: str | None,
                       period_start: datetime, token: str,
                       label: str) -> dict:
    """按 owner 发送责任人报告（通道 xiaoluban）。

    旧日报机制：每个 agent/责任方 owner 收到自己接收群的责任明细
    （render_text）。x 报统一重构时被误删（notification_log 实证
    agent:* 发送停在 2026-11-20）——恢复：与领导单条 x 报并行，
    责任人照常收各自的报告。

    - 窗口按 owner 增量跟踪（从该 owner 上次成功发送起）——
      中断期间的数据在恢复后的首条补齐；
    - 按 owner+周期去重：本周期已发过则跳过（force 可重发）；
    - 空报告 / 未配置接收群（target_id）/ 未启用 跳过。
    """
    sent = skipped = failed = 0
    try:
        reports = build_reports(owner_key=owner_key).get("agents", [])
    except Exception as e:
        log("NOTIFY", f"{label}责任人报告构建失败: {e}")
        return {"sent": 0, "skipped": 0, "failed": 0, "error": str(e)}
    for report in reports:
        owner = report.get("owner_key", "")
        receiver = report.get("target_id") or ""
        if not report.get("enabled") or not receiver:
            skipped += 1
            continue
        if not force:
            last = last_sent_at(owner, _CHANNEL)
            if last is not None and last >= period_start:
                skipped += 1
                continue
        if _is_empty(report):
            skipped += 1
            continue
        text = render_text(report, period_label=label)
        ok, detail = xiaoluban.send_message(receiver, text, token=token)
        window = report.get("window") or {}
        record_send(
            owner, receiver,
            window.get("start", ""), window.get("end", ""),
            content_hash(text),
            "sent" if ok else "failed",
            None if ok else detail,
        )
        if ok:
            sent += 1
            log("NOTIFY", f"{label}责任人报告发送成功: {owner} -> {receiver}")
        else:
            failed += 1
            log("NOTIFY", f"{label}责任人报告发送失败: {owner} -> {receiver}: {detail}")
    log("NOTIFY", f"{label}责任人报告发送完成: "
                  f"sent={sent} skipped={skipped} failed={failed}")
    return {"sent": sent, "skipped": skipped, "failed": failed}


def run_report(force: bool = False, owner_key: str | None = None,
               period: str | None = None) -> dict:
    """构建并发送定期报告（日报/周报/月报），返回统计。

    双通道并行：
    - **责任人单**（旧日报机制，通道 xiaoluban）：每个 owner 的责任
      明细发到各自接收群（target_id），按 owner+周期独立去重；
    - **x 报**（领导单条汇总，通道 xiaoluban-report，接收群按周期
      配置 notify_report_receiver_*）：全 owner（enabled）汇总一条。

    - 周期可配置（notify_report_period：daily/weekly/monthly），
      标题按周期（日报/周报/月报）；传 ``period`` 可临时覆盖（手动触发某一期）；
    - 内容=该报告周期的全量汇总（日报=当天全部；周报=上周全部、
      月报=上月全部——周期报告在周期起点当天发送，内容是上一个
      完整周期），显式窗口=窗口起点 → 窗口终点，不是增量；
    - 通道/窗口跟踪独立（xiaoluban-report），周期级去重
      （owner_key=__combined__）：本周期已发送过则跳过（force 可重发）；
    - 全部 owner 空报告时不发送；接收群未配置时不发送。
    """
    config = get_report_config()
    period = str(period or config["period"]).lower()
    if period not in ("daily", "weekly", "monthly"):
        period = config["period"]
    label = _period_label(period)
    token = xiaoluban.get_token()
    if not token:
        log("NOTIFY", "小鲁班 token 未配置，跳过定期报告发送")
        return {"sent": 0, "skipped": 0, "failed": 0, "error": "no_token"}

    period_start = _period_start_utc(period)

    # 统计窗口：周/月报在周期起点当天发送（weekday=1 周一 / mday=1 一号），
    # 此时 period_start 就是今天/本月 1 号——若直接当窗口起点，周报只剩
    # 当天几小时的数据。期报内容 = **上一个完整周期**：
    #   周报 = 上周一 00:00 ~ 本周一 00:00（今天恰逢周一时即上周全量）；
    #   月报 = 上月 1 号 00:00 ~ 本月 1 号 00:00。
    # 去重锚点仍用 period_start（本周一/本月 1 号）——保证一周/一月只发一次；
    # 日报窗口不变（当天 00:00 → 现在，用户定稿）。
    if period == "weekly":
        window_start = period_start - timedelta(days=7)
        window_end = period_start
    elif period == "monthly":
        this_first = _now_local().date().replace(day=1)
        prev_first = (this_first - timedelta(days=1)).replace(day=1)
        window_start = datetime.combine(prev_first, dt_time(0, 0)) \
            - timedelta(hours=8)
        window_end = period_start
    else:
        window_start = period_start
        window_end = None  # 日报：窗口终点 = 现在（构建时刻）

    # 责任人单（agent/责任方各自接收群，通道 xiaoluban）：
    # 恢复旧日报的按 owner 发送（x 报统一重构时被误删，
    # notification_log 实证 agent:* 发送停在 2026-11-20）——
    # 与领导单条 x 报并行；独立去重（owner+周期），空报告跳过，
    # 不受 x 报接收群未配置/空/去重影响。
    owners = _send_owner_reports(
        force=force, owner_key=owner_key,
        period_start=period_start, token=token, label=label)

    receiver = (config.get("receivers") or {}).get(period, "")
    if not receiver:
        log("NOTIFY", f"{label}接收群未配置"
                      f"（notify_report_receiver_{period}），跳过发送")
        return {**owners, "error": "no_receiver"}
    # 上次成功发送时间：用于周期级去重（本周期已发则跳过）。
    prev_sent = last_sent_at(_REPORT_OWNER_KEY, _CHANNEL_REPORT)
    if not force:
        if prev_sent is not None and prev_sent >= period_start:
            log("NOTIFY", f"{label}本周期已发送过，跳过")
            return {**owners, "skipped": owners.get("skipped", 0) + 1,
                    "error": "dedup"}
    # 「上期对比」锚点：日报=上次实际发送（日报起点与上次发送只差几小时，
    # 用起点会把当天早上误当上期）；周/月报=**本报告窗口起点**——上一次
    # 发送可能落在窗口内或早于窗口（如周期刚从日报切到周报时，上次发送是
    # 12-03），用"上次发送"会把本周的修复/趋势变化吞掉显示持平。
    prev_as_of = prev_sent if period == "daily" else window_start

    # 内容=该报告周期的全量汇总（周报=上周全部、月报=上月全部；
    # 日报=当天全部），不是「上次发送以来的增量」——显式 since/until
    # 覆盖 build_reports 的 per-owner 增量窗口。
    reports = build_reports(
        owner_key=None, force=force,
        since=window_start.isoformat(),
        until=(window_end.isoformat() if window_end else None),
        channel=_CHANNEL_REPORT).get("agents", [])
    enabled_reports = [r for r in reports if r.get("enabled")]
    # 没数据的 owner 不进汇总消息——判空口径：本周期无评测、无新增
    # 问题单、无指标，**且未关闭问题单为 0**（未关闭数也算数据：
    # 有存量待办就显示，只有彻底没有任何数据才整节省略）
    def _no_data_at_all(r: dict) -> bool:
        if not _is_empty(r):
            return False
        open_map = r.get("open_issues") or {}
        open_count = int(open_map.get("count",
                                      open_map.get("total", 0)) or 0)
        return open_count <= 0

    non_empty_reports = [r for r in enabled_reports
                         if not _no_data_at_all(r)]
    if not non_empty_reports:
        log("NOTIFY", f"{label}全部 owner 空报告，跳过发送")
        return {**owners, "skipped": owners.get("skipped", 0) + 1,
                "error": "empty"}

    # x 报只发一条（领导视角：误报率趋势 → 根因分布 → 修复进展 → 欠账）。
    # 责任明细由上方 _send_owner_reports 定向发到各责任人接收群。
    window = non_empty_reports[0].get("window") or {}
    until = (_parse_dt(window.get("end"))
             or datetime.now(timezone.utc).replace(tzinfo=None))
    text = render_leader_text(
        label, window_start, until, get_public_url(),
        prev_as_of=prev_as_of)
    ok, detail = xiaoluban.send_message(receiver, text, token=token)
    record_send(
        _REPORT_OWNER_KEY, receiver,
        window.get("start", ""), window.get("end", ""),
        content_hash(text),
        "sent" if ok else "failed",
        None if ok else detail,
        channel=_CHANNEL_REPORT,
    )
    if ok:
        log("NOTIFY", f"{label}发送成功 -> {receiver}")
        # 发送成功后固化快照，供报表看板按周期查询固定数据
        from .report_snapshot import save_from_send
        save_from_send(period, window_start, until, text)
        return {"sent": owners.get("sent", 0) + 1,
                "skipped": owners.get("skipped", 0),
                "failed": owners.get("failed", 0)}
    log("NOTIFY", f"{label}发送失败 -> {receiver}: {detail}")
    return {"sent": owners.get("sent", 0),
            "skipped": owners.get("skipped", 0),
            "failed": owners.get("failed", 0) + 1, "error": detail}


def trigger_report(owner_key: str | None = None,
                   period: str | None = None) -> dict:
    """手动触发一次定期报告发送（异步），返回启动状态。"""
    global _running
    with _run_guard:
        if _running or _lock.locked():
            return {"status": "running"}
        _running = True

    def _worker():
        global _running
        try:
            run_report(force=True, owner_key=owner_key, period=period)
        except Exception as e:
            log("NOTIFY", f"手动定期报告发送异常: {e}")
        finally:
            with _run_guard:
                _running = False

    threading.Thread(target=_worker, name="notify-report-manual",
                     daemon=True).start()
    return {"status": "started", "owner_key": owner_key}


def schedule_loop(stop_event: threading.Event | None = None) -> None:
    """后台线程：定期报告（x 报=日报/周报/月报，周期可配置）触发 run_report。

    注意：必须声明 global _report_try_date。函数体内有赋值，缺 global 时
    Python 会把它当局部变量，首次读取就抛 UnboundLocalError，定时线程
    直接退出。
    """
    global _report_try_date, _snapshot_try_date
    log("NOTIFY", "定期报告定时线程启动（x 报=日报/周报/月报，周期可配置）")
    # 记录快照启用日（上线日）：只从这天起生成/展示周期，不回补历史
    try:
        from .report_snapshot import ensure_since
        ensure_since()
    except Exception as e:
        log("NOTIFY", f"报表快照启用日记录失败: {e}")
    while True:
        if stop_event is not None and stop_event.is_set():
            log("NOTIFY", "定期报告定时线程停止")
            return
        now = _now_local()
        today = now.strftime("%Y-%m-%d")
        # 报表快照：每天 00:10 之后生成已结束周期的快照（日=昨天；周一=上周；
        # 1 号=上月）。用 >= 做启动补跑（重启错过 00:10 也能补），
        # _snapshot_try_date 保证每天只尝试一次；已结束周期强制重算，
        # 覆盖之前可能生成过的「未结束」部分快照。
        if now.strftime("%H:%M") >= "00:10" and _snapshot_try_date != today:
            _snapshot_try_date = today
            try:
                from .report_snapshot import generate_due_snapshots
                generate_due_snapshots(now)
            except Exception as e:
                log("NOTIFY", f"报表快照自动生成异常: {e}")
        # 到达配置周期触发日（含）之后的每个工作日、且本周期尚未发送过
        # （周期级去重兜底），在配置时间那一分钟触发一次；配置日遇节假日
        # 自然顺延到下一个工作日补发。_report_try_date 保证每天只尝试一次。
        report_config = get_report_config()
        if (now.strftime("%H:%M") == report_config["time"]
                and _report_due_today(now, report_config)
                and _report_try_date != today):
            _report_try_date = today
            if not is_workday(now.date()):
                log("NOTIFY", f"今天非工作日，跳过 {today} 定期报告发送（顺延）")
            else:
                try:
                    run_report()
                except Exception as e:
                    log("NOTIFY", f"定期报告发送异常: {e}")
        time.sleep(30)
