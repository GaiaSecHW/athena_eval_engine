"""漏洞五要素卡片只读查询。

- GET /api/v2/vuln-cards/{entity_kind}/{entity_id}
    按实体（baseline_case / raw_case / dts_issue）查看绑定卡片、
    来源哈希与 prompt 版本，用于匹配审计与误判复盘。
"""
from __future__ import annotations

from fastapi import APIRouter, HTTPException

from ..lifecycle.vuln_card import get_entity_card_info

router = APIRouter(prefix="/api/v2/vuln-cards", tags=["vuln-cards"])


@router.get("/{entity_kind}/{entity_id}")
def get_card(entity_kind: str, entity_id: str):
    kind = (entity_kind or "").strip()
    eid = (entity_id or "").strip()
    if not kind or not eid:
        raise HTTPException(status_code=400,
                            detail="entity_kind and entity_id are required")
    try:
        info = get_entity_card_info(kind, eid)
    except Exception as e:
        raise HTTPException(status_code=500,
                            detail=f"读取五要素卡片失败: {e}")
    if info is None:
        raise HTTPException(status_code=404, detail="card not found")
    return info
