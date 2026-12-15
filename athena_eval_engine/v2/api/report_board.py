"""报表看板 API — 日报/周报/月报快照查询与生成。

- GET  /api/v2/report-board/periods?period_type=daily
      可选周期列表（近期自然周期 + 已生成快照）
- GET  /api/v2/report-board/snapshots?period_type=daily
      已生成的快照列表（不含正文）
- GET  /api/v2/report-board/snapshot?period_type=&period_key=
      读取单个快照（固定数据）
- POST /api/v2/report-board/snapshot
      按周期生成/刷新快照（force=true 覆盖已存在的）
- GET  /api/v2/report-board/trends?months=6&top=20&department=&page=1
      问题趋势：部门 + 项目 + 月的误报率 / 平均每任务漏洞数
      （department 按首层部门名过滤；top/page 按项目分页）
"""
from __future__ import annotations

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from ..notify import report_snapshot
from ..notify.report_trends import build_issue_trends

router = APIRouter(prefix="/api/v2/report-board", tags=["report-board"])


class SnapshotGenerate(BaseModel):
    period_type: str
    period_key: str
    force: bool = False


def _validate_type(period_type: str) -> str:
    value = (period_type or "").strip().lower()
    if value not in report_snapshot.PERIODS:
        raise HTTPException(
            status_code=400,
            detail="period_type must be daily/weekly/monthly")
    return value


@router.get("/periods")
def list_periods(period_type: str = "daily"):
    value = _validate_type(period_type)
    try:
        return {"period_type": value,
                "periods": report_snapshot.available_periods(value)}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.get("/snapshots")
def list_snapshots(period_type: str = "daily"):
    value = _validate_type(period_type)
    return {"period_type": value,
            "snapshots": report_snapshot.list_snapshots(value)}


@router.get("/snapshot")
def get_snapshot(period_type: str = "daily", period_key: str = ""):
    value = _validate_type(period_type)
    key = (period_key or "").strip()
    if not key:
        raise HTTPException(status_code=400, detail="period_key is required")
    try:
        snap = report_snapshot.get_snapshot(value, key)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if not snap:
        raise HTTPException(status_code=404, detail="snapshot not found")
    return snap


@router.get("/trends")
def issue_trends(months: int = 6, top: int = 20,
                 department: str = "", page: int = 1,
                 source: str = "platform"):
    """问题趋势：部门 + 项目 + 月的误报率 / 平均每任务漏洞数。

    ``department`` 按首层部门名过滤，空则返回全部部门；
    ``top`` 为每页项目数，``page`` 为页码（项目按漏洞量降序分页）。
    """
    try:
        return build_issue_trends(
            months=months, top=top, department=department, page=page,
            source=source)
    except Exception as e:
        raise HTTPException(status_code=500,
                            detail=f"问题趋势统计失败: {e}")


@router.post("/snapshot")
def generate_snapshot(body: SnapshotGenerate):
    value = _validate_type(body.period_type)
    key = (body.period_key or "").strip()
    if not key:
        raise HTTPException(status_code=400, detail="period_key is required")
    try:
        return report_snapshot.generate_snapshot(
            value, key, force=bool(body.force))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500,
                            detail=f"生成报表快照失败: {e}")
