"""报告管理 API"""
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func
from datetime import datetime
from app.core.database import get_db
from app.models.report import Report
from app.schemas.report import (
    ReportResponse, ReportConfirmRequest, ReportExportRequest, ReportListResponse,
)

router = APIRouter(prefix="/api/reports", tags=["reports"])


@router.get("", response_model=ReportListResponse)
async def list_reports(
    task_id: str | None = Query(None),
    status: str | None = Query(None),
    limit: int = Query(50, le=100),
    offset: int = Query(0),
    db: AsyncSession = Depends(get_db),
):
    """获取报告列表"""
    query = select(Report)
    if task_id:
        query = query.where(Report.task_id == task_id)
    if status:
        query = query.where(Report.status == status)
    query = query.order_by(Report.created_at.desc())

    result = await db.execute(query.offset(offset).limit(limit))
    reports = result.scalars().all()

    total = (await db.execute(select(func.count()).select_from(Report))).scalar() or 0
    drafts = (await db.execute(
        select(func.count()).select_from(Report).where(Report.status == "draft")
    )).scalar() or 0
    confirmed = (await db.execute(
        select(func.count()).select_from(Report).where(Report.status == "confirmed")
    )).scalar() or 0
    exported = (await db.execute(
        select(func.count()).select_from(Report).where(Report.exported == True)
    )).scalar() or 0

    return ReportListResponse(
        reports=[ReportResponse.model_validate(r) for r in reports],
        total=total,
        drafts=drafts,
        confirmed=confirmed,
        exported=exported,
    )


@router.get("/{report_id}", response_model=ReportResponse)
async def get_report(report_id: str, db: AsyncSession = Depends(get_db)):
    """获取单个报告"""
    result = await db.execute(select(Report).where(Report.id == report_id))
    report = result.scalar_one_or_none()
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")
    return report


@router.post("/{report_id}/confirm", response_model=ReportResponse)
async def confirm_report(
    report_id: str,
    req: ReportConfirmRequest,
    db: AsyncSession = Depends(get_db),
):
    """确认报告"""
    result = await db.execute(select(Report).where(Report.id == report_id))
    report = result.scalar_one_or_none()
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")

    report.status = "confirmed"
    report.confirmed_by = "human"
    report.exploitability_score += req.exploitability_adjust
    report.confirmed_at = datetime.utcnow()
    await db.flush()
    await db.refresh(report)
    return report


@router.post("/{report_id}/export", response_model=ReportResponse)
async def export_report(
    report_id: str,
    req: ReportExportRequest,
    db: AsyncSession = Depends(get_db),
):
    """导出报告"""
    result = await db.execute(select(Report).where(Report.id == report_id))
    report = result.scalar_one_or_none()
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")

    report.exported = True
    report.export_format = req.format
    report.exported_at = datetime.utcnow()
    await db.flush()
    await db.refresh(report)
    return report
