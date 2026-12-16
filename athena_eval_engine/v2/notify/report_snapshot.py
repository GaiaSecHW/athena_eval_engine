"""日报/周报/月报快照 — 固定数据供报表看板查询。

周期键：
- daily   ``YYYY-MM-DD``（按发送日/自然日）
- weekly  ``YYYY-Www``（ISO 周，如 2026-W49）
- monthly ``YYYY-MM``

窗口统一按 Asia/Shanghai 自然周期计算，落库时转成 UTC naive（与
``build_reports`` / ``render_leader_text`` 的入参口径一致）。当前周期
尚未结束时窗口终点取「现在」，历史周期取完整周期终点。

快照在定期报告发送成功后自动落库（见 scheduler.run_report），也可由
看板按需生成。生成后正文与结构化指标固化，不随后续数据变化——
这是「固定数据供查询」的核心。
"""
from __future__ import annotations

import calendar
import json
import re
from datetime import date, datetime, timedelta, timezone

from .daily_report import (
    _confirmation_snapshot,
    _fix_rate_snapshot,
    _iso,
    _leader_window_stats,
    get_env_name,
    get_public_url,
)
from .report_templates import render_period_text
from ..infra.db_utils import db_query as _db_query
from ..infra.log_util import log

PERIODS = ("daily", "weekly", "monthly")
LABELS = {"daily": "日报", "weekly": "周报", "monthly": "月报"}

_DAILY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_WEEKLY_RE = re.compile(r"^(\d{4})-W(\d{2})$")
_MONTHLY_RE = re.compile(r"^(\d{4})-(\d{2})$")

# 快照启用日（上线日）：只从这一天起生成/展示周期，不回补历史。
# 首次访问/定时线程启动时写入 system_config，之后固定不变。
_SINCE_KEY = "report_snapshot_since"
# 下拉周期数量上限（防止启用日很久后列表过长）
_MAX_PERIODS = {"daily": 370, "weekly": 60, "monthly": 36}


def _now_local() -> datetime:
    return datetime.now(timezone(timedelta(hours=8)))


def _now_utc() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _local_to_utc(local_naive: datetime) -> datetime:
    return local_naive - timedelta(hours=8)


def _utc_to_local(utc_naive: datetime) -> datetime:
    return utc_naive + timedelta(hours=8)


def period_key_for(period_type: str, d: date) -> str:
    """自然日 → 周期键。"""
    if period_type == "daily":
        return d.strftime("%Y-%m-%d")
    if period_type == "weekly":
        iso = d.isocalendar()
        return f"{iso[0]}-W{iso[1]:02d}"
    return d.strftime("%Y-%m")


def parse_period_key(period_type: str, period_key: str) -> tuple[datetime, datetime]:
    """周期键 → (UTC naive 窗口起点, 窗口终点)。

    当前周期窗口终点取现在（未结束），历史周期取完整周期终点。
    """
    key = (period_key or "").strip()
    now_utc = _now_utc()
    if period_type == "daily":
        if not _DAILY_RE.match(key):
            raise ValueError(f"invalid daily period_key: {period_key}")
        d = datetime.strptime(key, "%Y-%m-%d").date()
        start_local = datetime.combine(d, datetime.min.time())
        end_local = start_local + timedelta(days=1)
    elif period_type == "weekly":
        m = _WEEKLY_RE.match(key)
        if not m:
            raise ValueError(f"invalid weekly period_key: {period_key}")
        year, week = int(m.group(1)), int(m.group(2))
        monday = date.fromisocalendar(year, week, 1)
        start_local = datetime.combine(monday, datetime.min.time())
        end_local = start_local + timedelta(days=7)
    elif period_type == "monthly":
        m = _MONTHLY_RE.match(key)
        if not m:
            raise ValueError(f"invalid monthly period_key: {period_key}")
        year, month = int(m.group(1)), int(m.group(2))
        if not 1 <= month <= 12:
            raise ValueError(f"invalid monthly period_key: {period_key}")
        start_local = datetime(year, month, 1)
        _, days = calendar.monthrange(year, month)
        end_local = start_local + timedelta(days=days)
    else:
        raise ValueError(f"invalid period_type: {period_type}")

    start_utc = _local_to_utc(start_local)
    # 窗口终点取自然周期最后一天的 23:59:59（含），而不是下周期 00:00；
    # 所有统计 SQL 都是 <= until，这样不会把下周期 00:00 的记录算进来。
    end_utc = _local_to_utc(end_local) - timedelta(microseconds=1)
    if end_utc > now_utc:
        end_utc = now_utc
    return start_utc, end_utc


def _prev_period_window(period_type: str,
                        start: datetime) -> tuple[datetime, datetime]:
    """返回上一个完整周期的 [start, end]（end 含，减 1 微秒）。"""
    if period_type == "daily":
        prev_start = start - timedelta(days=1)
    elif period_type == "weekly":
        prev_start = start - timedelta(days=7)
    elif period_type == "monthly":
        if start.month == 1:
            prev_start = start.replace(year=start.year - 1, month=12)
        else:
            prev_start = start.replace(month=start.month - 1)
    else:
        prev_start = start - timedelta(days=30)
    return prev_start, start - timedelta(microseconds=1)


def get_since_date() -> date:
    """快照启用日（上线日）。首次调用时写入当天并固定。"""
    def _read(cur):
        cur.execute(
            "SELECT config_value FROM system_config WHERE config_key=%s",
            (_SINCE_KEY,))
        row = cur.fetchone()
        return (row[0] or "").strip() if row else ""

    value = _db_query(_read)
    if _DAILY_RE.match(value or ""):
        try:
            return datetime.strptime(value, "%Y-%m-%d").date()
        except ValueError:
            pass
    today = _now_local().date()
    text = today.strftime("%Y-%m-%d")

    def _write(cur):
        cur.execute(
            "INSERT INTO system_config (config_key, config_value) "
            "VALUES (%s, %s) "
            "ON DUPLICATE KEY UPDATE config_value=VALUES(config_value)",
            (_SINCE_KEY, text))
    _db_query(_write)
    log("REPORT", f"报表快照启用日已记录: {text}（不回补历史）")
    return today


def ensure_since() -> date:
    """启动时确保启用日已记录。"""
    return get_since_date()


def available_periods(period_type: str) -> list[dict]:
    """看板下拉可选的周期：从启用日起的自然周期 + 已生成快照，去重。"""
    if period_type not in PERIODS:
        raise ValueError(f"invalid period_type: {period_type}")
    now = _now_local()
    since = get_since_date()
    since_start = datetime.combine(since, datetime.min.time())
    keys: list[str] = []
    limit = _MAX_PERIODS[period_type]

    def _add(key: str) -> bool:
        """周期终点晚于启用时刻才纳入（含上线所在的周期）。"""
        _, end_utc = parse_period_key(period_type, key)
        if _utc_to_local(end_utc) <= since_start:
            return False
        keys.append(key)
        return len(keys) < limit

    if period_type == "daily":
        d = now.date()
        while _add(period_key_for("daily", d)):
            d -= timedelta(days=1)
    elif period_type == "weekly":
        monday = now.date() - timedelta(days=now.date().weekday())
        while _add(period_key_for("weekly", monday)):
            monday -= timedelta(weeks=1)
    else:
        year, month = now.year, now.month
        while _add(f"{year:04d}-{month:02d}"):
            month -= 1
            if month == 0:
                year, month = year - 1, 12

    existing = {s["period_key"]: s for s in list_snapshots(period_type)}
    result: list[dict] = []
    seen: set[str] = set()
    for key in keys + sorted(existing, reverse=True):
        if key in seen:
            continue
        seen.add(key)
        snap = existing.get(key)
        result.append({
            "period_key": key,
            "label": _period_label(period_type, key),
            "has_snapshot": snap is not None,
            "generated_at": (snap or {}).get("generated_at", ""),
        })
    return result


def _period_label(period_type: str, period_key: str) -> str:
    if period_type == "daily":
        return period_key
    if period_type == "weekly":
        m = _WEEKLY_RE.match(period_key or "")
        if m:
            return f"{m.group(1)} 第{int(m.group(2))}周"
    return period_key


def _snapshot_row_to_dict(row) -> dict:
    (env_name, period_type, period_key, window_start, window_end,
     leader_text, payload, generated_at) = row
    try:
        payload = json.loads(payload) if payload else {}
    except (TypeError, ValueError):
        payload = {}
    return {
        "env_name": env_name or "",
        "period_type": period_type,
        "period_key": period_key,
        "label": LABELS.get(period_type, period_type),
        "window_start": _iso(window_start),
        "window_end": _iso(window_end),
        "window_start_local": _fmt_local(window_start),
        "window_end_local": _fmt_local(window_end),
        "leader_text": leader_text or "",
        "payload": payload,
        "generated_at": (generated_at.isoformat() if generated_at else ""),
    }


def _fmt_local(utc_naive: datetime | None) -> str:
    if not utc_naive:
        return "-"
    return _utc_to_local(utc_naive).strftime("%Y-%m-%d %H:%M")


def get_snapshot(period_type: str, period_key: str) -> dict | None:
    """读取已固化的快照；不存在返回 None。"""
    env = get_env_name()

    def _do(cur):
        cur.execute(
            "SELECT env_name, period_type, period_key, window_start, "
            "       window_end, leader_text, payload, generated_at "
            "FROM report_snapshot "
            "WHERE env_name=%s AND period_type=%s AND period_key=%s",
            (env, period_type, period_key))
        return cur.fetchone()

    row = _db_query(_do)
    return _snapshot_row_to_dict(row) if row else None


def list_snapshots(period_type: str) -> list[dict]:
    """列出某类型已生成的快照（按周期倒序，不含正文）。"""
    env = get_env_name()

    def _do(cur):
        cur.execute(
            "SELECT period_key, window_start, window_end, generated_at "
            "FROM report_snapshot "
            "WHERE env_name=%s AND period_type=%s "
            "ORDER BY period_key DESC",
            (env, period_type))
        return cur.fetchall()

    return [
        {
            "period_key": r[0],
            "label": _period_label(period_type, r[0]),
            "window_start": _iso(r[1]),
            "window_end": _iso(r[2]),
            "generated_at": (r[3].isoformat() if r[3] else ""),
        }
        for r in _db_query(_do)
    ]


def _upsert_snapshot(period_type: str, period_key: str,
                     window_start: datetime, window_end: datetime,
                     leader_text: str, payload: dict) -> None:
    env = get_env_name()

    def _do(cur):
        cur.execute(
            "INSERT INTO report_snapshot "
            "(env_name, period_type, period_key, window_start, window_end, "
            " leader_text, payload, generated_at) "
            "VALUES (%s,%s,%s,%s,%s,%s,%s,CURRENT_TIMESTAMP(3)) "
            "ON DUPLICATE KEY UPDATE "
            "  window_start=VALUES(window_start), "
            "  window_end=VALUES(window_end), "
            "  leader_text=VALUES(leader_text), "
            "  payload=VALUES(payload), "
            "  generated_at=CURRENT_TIMESTAMP(3)",
            (env, period_type, period_key, window_start, window_end,
             leader_text, json.dumps(payload, ensure_ascii=False)))
    _db_query(_do)


def generate_snapshot(period_type: str, period_key: str,
                      force: bool = False) -> dict:
    """按周期生成并固化快照；已存在且 force=False 时直接返回旧快照。"""
    if period_type not in PERIODS:
        raise ValueError(f"invalid period_type: {period_type}")
    if not force:
        existing = get_snapshot(period_type, period_key)
        if existing:
            return existing

    window_start, window_end = parse_period_key(period_type, period_key)
    # 不回补历史：周期终点不晚于启用时刻的视为历史周期（已存在快照仍可查）
    since_start = datetime.combine(get_since_date(), datetime.min.time())
    if _utc_to_local(window_end) <= since_start:
        raise ValueError("该周期早于快照启用日，不生成历史快照")
    # 上期锚点：日报=前一天同一时刻；周/月报=本窗口起点（与 x 报口径一致）
    if period_type == "daily":
        prev_as_of = window_start - timedelta(days=1)
    else:
        prev_as_of = window_start

    label = LABELS.get(period_type, period_type)
    text = render_period_text(
        period_type, window_start, window_end, get_public_url(),
        prev_as_of=prev_as_of)
    prev_start, prev_end = _prev_period_window(period_type, window_start)
    payload = {
        "window": {"start": _iso(window_start), "end": _iso(window_end)},
        "confirmation": _confirmation_snapshot(since=window_start,
                                               until=window_end),
        "prev_confirmation": _confirmation_snapshot(since=prev_start,
                                                    until=prev_end),
        "fix_rate": _fix_rate_snapshot(as_of=window_end),
        "prev_fix_rate": _fix_rate_snapshot(as_of=prev_as_of),
        "leader_stats": _leader_window_stats(window_start, window_end),
    }
    _upsert_snapshot(period_type, period_key, window_start, window_end,
                     text, payload)
    log("REPORT", f"报表快照已生成: {period_type} {period_key} "
                  f"({_fmt_local(window_start)} ~ {_fmt_local(window_end)})")
    return get_snapshot(period_type, period_key) or {
        "env_name": get_env_name(),
        "period_type": period_type,
        "period_key": period_key,
        "label": label,
        "window_start": _iso(window_start),
        "window_end": _iso(window_end),
        "window_start_local": _fmt_local(window_start),
        "window_end_local": _fmt_local(window_end),
        "leader_text": text,
        "payload": payload,
        "generated_at": "",
    }


def save_from_send(period_type: str, window_start: datetime,
                   window_end: datetime, leader_text: str) -> None:
    """定期报告发送成功后自动固化快照（失败只记日志，不影响发送）。"""
    try:
        if period_type not in PERIODS:
            return
        # 日报快照统一由每日 00:10 的「自然日」任务生成：发送版日报会跨
        # 周末/节假日，窗口与自然日不一致，不在这里固化，避免覆盖自然日快照。
        if period_type == "daily":
            return
        # 周期键取窗口起点对应的自然周期：周报=上周一所在 ISO 周，
        # 月报=上月 1 号所在月。
        key_date = _utc_to_local(window_start).date()
        period_key = period_key_for(period_type, key_date)
        prev_as_of = window_start
        prev_start, prev_end = _prev_period_window(period_type, window_start)
        payload = {
            "window": {"start": _iso(window_start), "end": _iso(window_end)},
            "confirmation": _confirmation_snapshot(since=window_start,
                                                   until=window_end),
            "prev_confirmation": _confirmation_snapshot(since=prev_start,
                                                        until=prev_end),
            "fix_rate": _fix_rate_snapshot(as_of=window_end),
            "prev_fix_rate": _fix_rate_snapshot(as_of=prev_as_of),
            "leader_stats": _leader_window_stats(window_start, window_end),
        }
        _upsert_snapshot(period_type, period_key, window_start, window_end,
                         leader_text, payload)
        log("REPORT", f"发送后快照已固化: {period_type} {period_key}")
    except Exception as e:
        log("REPORT", f"发送后快照固化失败（不影响发送）: {e}")


def generate_due_snapshots(now_local: datetime | None = None) -> list[str]:
    """生成已结束周期的快照（上线后按日/周/月自动生成）。

    - 日报：每天生成「昨天」的快照（强制重算，覆盖之前的部分快照）；
      并补齐近 7 天缺失的日报（停机补跑）；
    - 周报：周一强制生成「上一周」；其他日若上一周缺失则补；
    - 月报：1 号强制生成「上个月」；其他日若上个月缺失则补。
    返回本次生成的周期键列表。
    """
    now = now_local or _now_local()
    since_start = datetime.combine(get_since_date(), datetime.min.time())
    made: list[str] = []
    existing = {p: {s["period_key"] for s in list_snapshots(p)}
                for p in PERIODS}

    def _make(period_type: str, d: date, force: bool) -> None:
        key = period_key_for(period_type, d)
        try:
            _, end_utc = parse_period_key(period_type, key)
            if _utc_to_local(end_utc) <= since_start:
                return
            if not force and key in existing[period_type]:
                return
            generate_snapshot(period_type, key, force=True)
            existing[period_type].add(key)
            made.append(f"{period_type}:{key}")
        except Exception as e:
            log("REPORT", f"自动生成快照失败 {period_type} {key}: {e}")

    # 日报：昨天强制重算；近 7 天缺失的补齐
    _make("daily", now.date() - timedelta(days=1), force=True)
    for i in range(2, 8):
        _make("daily", now.date() - timedelta(days=i), force=False)
    # 周报：上一周 = 本周一的前一天所在的 ISO 周（任意一天都指向最近完整周）
    current_monday = now.date() - timedelta(days=now.date().weekday())
    _make("weekly", current_monday - timedelta(days=1),
          force=(now.isoweekday() == 1))
    # 月报：上个月 = 本月 1 号的前一天所在的月
    _make("monthly", now.date().replace(day=1) - timedelta(days=1),
          force=(now.day == 1))
    if made:
        log("REPORT", f"自动生成报表快照: {', '.join(made)}")
    return made
