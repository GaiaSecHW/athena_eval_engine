"""环境标识 → HIS 区域（green / yellow）解析。

System 页的「环境标识」是给人看的日报前缀（如“黄区环境”），HIS 任务的
``region`` 字段是 ``green`` / ``yellow``。两者不能直接比较，必须归一。
优先使用显式的 ``EVAL_HIS_REGION``；未显式配置时从环境标识推断。
"""
from __future__ import annotations

from ...config_loader import EVAL_ENV_NAME, HIS_REGION_CONFIG


def normalize_region(value: str) -> str:
    """把 green/yellow/绿区环境/黄区环境 等写法归一成 green/yellow。"""
    text = str(value or "").strip().lower()
    if not text:
        return ""
    if "黄" in text or text in ("yellow", "y", "yel"):
        return "yellow"
    if "绿" in text or text in ("green", "g", "grn"):
        return "green"
    return ""


def current_env_name() -> str:
    """当前环境标识：优先 DB（System 页保存值），回退环境变量。"""
    try:
        from ..notify.daily_report import get_env_name
        return get_env_name()
    except Exception:
        return EVAL_ENV_NAME


def resolve_his_region(env_name: str | None = None) -> str:
    """本环境应处理的 HIS 区域。未配置/无法识别时返回空串。"""
    explicit = normalize_region(HIS_REGION_CONFIG)
    if explicit:
        return explicit
    return normalize_region(env_name if env_name is not None else current_env_name())
