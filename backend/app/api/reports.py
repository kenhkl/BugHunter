"""报告管理 API"""
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func
from datetime import datetime
from app.api.deps import get_tenant_id, tenant_scope_condition
from app.core.database import get_db
from app.models.crash import Crash
from app.models.report import Report
from app.models.tenant import TaskTenant
from app.report.exporter import report_exporter
from app.schemas.report import (
    ReportResponse, ReportConfirmRequest, ReportExportRequest, ReportListResponse,
)

router = APIRouter(prefix="/api/reports", tags=["reports"])


def _scope(tenant_id: str):
    return tenant_scope_condition(tenant_id, TaskTenant.tenant_id, TaskTenant.task_id)


async def _get_scoped_report(db: AsyncSession, report_id: str, tenant_id: str):
    result = await db.execute(
        select(Report)
        .outerjoin(TaskTenant, Report.task_id == TaskTenant.task_id)
        .where(Report.id == report_id, _scope(tenant_id))
    )
    return result.scalar_one_or_none()


@router.get("", response_model=ReportListResponse)
async def list_reports(
    task_id: str | None = Query(None),
    status: str | None = Query(None),
    limit: int = Query(50, le=100),
    offset: int = Query(0),
    db: AsyncSession = Depends(get_db),
    tenant_id: str = Depends(get_tenant_id),
):
    """获取当前租户的报告列表"""
    base_filters = [_scope(tenant_id)]
    if task_id:
        base_filters.append(Report.task_id == task_id)

    query = (
        select(Report)
        .outerjoin(TaskTenant, Report.task_id == TaskTenant.task_id)
        .where(*base_filters)
    )
    if status:
        query = query.where(Report.status == status)
    query = query.order_by(Report.created_at.desc())

    result = await db.execute(query.offset(offset).limit(limit))
    reports = result.scalars().all()

    def _count(*extra):
        return (
            select(func.count())
            .select_from(Report)
            .outerjoin(TaskTenant, Report.task_id == TaskTenant.task_id)
            .where(*base_filters, *extra)
        )

    total = (await db.execute(_count())).scalar() or 0
    drafts = (await db.execute(_count(Report.status == "draft"))).scalar() or 0
    confirmed = (await db.execute(_count(Report.status == "confirmed"))).scalar() or 0
    exported = (await db.execute(_count(Report.exported == True))).scalar() or 0

    return ReportListResponse(
        reports=[ReportResponse.model_validate(r) for r in reports],
        total=total,
        drafts=drafts,
        confirmed=confirmed,
        exported=exported,
    )


@router.get("/{report_id}", response_model=ReportResponse)
async def get_report(
    report_id: str,
    db: AsyncSession = Depends(get_db),
    tenant_id: str = Depends(get_tenant_id),
):
    """获取单个报告"""
    report = await _get_scoped_report(db, report_id, tenant_id)
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")
    return report


@router.post("/{report_id}/confirm", response_model=ReportResponse)
async def confirm_report(
    report_id: str,
    req: ReportConfirmRequest,
    db: AsyncSession = Depends(get_db),
    tenant_id: str = Depends(get_tenant_id),
):
    """确认报告"""
    report = await _get_scoped_report(db, report_id, tenant_id)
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
    tenant_id: str = Depends(get_tenant_id),
):
    """导出报告（返回 Markdown/JSON 内容并记录导出状态）"""
    report = await _get_scoped_report(db, report_id, tenant_id)
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")

    crash_result = await db.execute(
        select(Crash)
        .outerjoin(TaskTenant, Crash.task_id == TaskTenant.task_id)
        .where(Crash.id == report.crash_id, _scope(tenant_id))
    )
    crash = crash_result.scalar_one_or_none()

    try:
        fmt, content, ext = report_exporter.render(report, req.format, crash)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    report.exported = True
    report.export_format = fmt
    report.exported_at = datetime.utcnow()
    await db.flush()
    await db.refresh(report)

    response = ReportResponse.model_validate(report)
    response.export_content = content
    response.export_filename = f"bughunter-report-{report.id}.{ext}"
    return response
