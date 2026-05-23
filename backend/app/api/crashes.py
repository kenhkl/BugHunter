"""崩溃管理 API"""
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func
from sqlalchemy.dialects.postgresql import insert
from datetime import datetime
from app.core.database import get_db
from app.models.crash import Crash
from app.schemas.crash import (
    CrashEvent, CrashResponse, CrashConfirmRequest, CrashListResponse,
)

router = APIRouter(prefix="/api/crashes", tags=["crashes"])


@router.post("/ingest", status_code=201)
async def ingest_crash(event: CrashEvent):
    """Agent 上报崩溃事件（内部接口）"""
    return {"status": "ack", "crash_id": event.crash_id}


@router.get("", response_model=CrashListResponse)
async def list_crashes(
    task_id: str | None = Query(None),
    limit: int = Query(50, le=100),
    offset: int = Query(0),
    unclassified_only: bool = Query(False),
    db: AsyncSession = Depends(get_db),
):
    """获取崩溃列表"""
    query = select(Crash)
    if task_id:
        query = query.where(Crash.task_id == task_id)
    if unclassified_only:
        query = query.where(Crash.llm_classification == None)
    query = query.order_by(Crash.created_at.desc())

    result = await db.execute(query.offset(offset).limit(limit))
    crashes = result.scalars().all()

    total = (await db.execute(select(func.count()).select_from(Crash))).scalar() or 0
    classified = (await db.execute(
        select(func.count()).select_from(Crash).where(Crash.llm_classification != None)
    )).scalar() or 0
    real_vulns = (await db.execute(
        select(func.count()).select_from(Crash).where(Crash.is_real_vuln == True)
    )).scalar() or 0

    return CrashListResponse(
        crashes=[CrashResponse.model_validate(c) for c in crashes],
        total=total,
        classified=classified,
        unclassified=total - classified,
        real_vulns=real_vulns,
    )


@router.get("/{crash_id}", response_model=CrashResponse)
async def get_crash(crash_id: str, db: AsyncSession = Depends(get_db)):
    """获取单个崩溃详情"""
    result = await db.execute(select(Crash).where(Crash.id == crash_id))
    crash = result.scalar_one_or_none()
    if not crash:
        raise HTTPException(status_code=404, detail="Crash not found")
    return crash


@router.post("/classify", response_model=CrashResponse)
async def classify_crash(req: CrashConfirmRequest, db: AsyncSession = Depends(get_db)):
    """人工分类确认崩溃"""
    result = await db.execute(select(Crash).where(Crash.id == req.crash_id))
    crash = result.scalar_one_or_none()
    if not crash:
        raise HTTPException(status_code=404, detail="Crash not found")

    crash.human_classification = req.classification.value
    crash.is_real_vuln = req.classification.value == "real_vuln"
    crash.exploitability_adjust = req.exploitability_adjust
    crash.priority = req.priority
    crash.notes = req.notes
    crash.confirmed_at = datetime.utcnow()
    await db.flush()
    await db.refresh(crash)
    return crash
