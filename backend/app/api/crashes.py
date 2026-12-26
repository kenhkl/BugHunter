"""崩溃管理 API"""
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func
from datetime import datetime
from app.api.deps import get_tenant_id, tenant_scope_condition
from app.core.database import get_db
from app.models.crash import Crash
from app.models.tenant import TaskTenant
from app.schemas.crash import (
    CrashEvent, CrashResponse, CrashConfirmRequest, CrashListResponse,
    CrashClassification,
)

router = APIRouter(prefix="/api/crashes", tags=["crashes"])


def _scope(tenant_id: str):
    return tenant_scope_condition(tenant_id, TaskTenant.tenant_id, TaskTenant.task_id)


@router.post("/ingest", status_code=201)
async def ingest_crash(
    event: CrashEvent,
    tenant_id: str = Depends(get_tenant_id),
):
    """Agent 上报崩溃事件（内部接口，受全局 API Key 鉴权保护）"""
    return {"status": "ack", "crash_id": event.crash_id, "tenant_id": tenant_id}


@router.get("", response_model=CrashListResponse)
async def list_crashes(
    task_id: str | None = Query(None),
    limit: int = Query(50, le=100),
    offset: int = Query(0),
    unclassified_only: bool = Query(False),
    exclude_duplicates: bool = Query(False),
    db: AsyncSession = Depends(get_db),
    tenant_id: str = Depends(get_tenant_id),
):
    """获取当前租户的崩溃列表"""
    base_filters = [_scope(tenant_id)]
    if task_id:
        base_filters.append(Crash.task_id == task_id)

    query = (
        select(Crash)
        .outerjoin(TaskTenant, Crash.task_id == TaskTenant.task_id)
        .where(*base_filters)
    )
    if unclassified_only:
        query = query.where(Crash.llm_classification == None)
    if exclude_duplicates:
        query = query.where(Crash.duplicate_of == None)
    query = query.order_by(Crash.created_at.desc())

    result = await db.execute(query.offset(offset).limit(limit))
    crashes = result.scalars().all()

    def _count(*extra):
        stmt = (
            select(func.count())
            .select_from(Crash)
            .outerjoin(TaskTenant, Crash.task_id == TaskTenant.task_id)
            .where(*base_filters, *extra)
        )
        return stmt

    total = (await db.execute(_count())).scalar() or 0
    classified = (await db.execute(_count(Crash.llm_classification != None))).scalar() or 0
    real_vulns = (await db.execute(_count(Crash.is_real_vuln == True))).scalar() or 0

    return CrashListResponse(
        crashes=[CrashResponse.model_validate(c) for c in crashes],
        total=total,
        classified=classified,
        unclassified=total - classified,
        real_vulns=real_vulns,
    )


@router.get("/{crash_id}", response_model=CrashResponse)
async def get_crash(
    crash_id: str,
    db: AsyncSession = Depends(get_db),
    tenant_id: str = Depends(get_tenant_id),
):
    """获取单个崩溃详情"""
    result = await db.execute(
        select(Crash)
        .outerjoin(TaskTenant, Crash.task_id == TaskTenant.task_id)
        .where(Crash.id == crash_id, _scope(tenant_id))
    )
    crash = result.scalar_one_or_none()
    if not crash:
        raise HTTPException(status_code=404, detail="Crash not found")
    return crash


@router.post("/classify", response_model=CrashResponse)
async def classify_crash(
    req: CrashConfirmRequest,
    db: AsyncSession = Depends(get_db),
    tenant_id: str = Depends(get_tenant_id),
):
    """人工分类确认崩溃"""
    result = await db.execute(
        select(Crash)
        .outerjoin(TaskTenant, Crash.task_id == TaskTenant.task_id)
        .where(Crash.id == req.crash_id, _scope(tenant_id))
    )
    crash = result.scalar_one_or_none()
    if not crash:
        raise HTTPException(status_code=404, detail="Crash not found")

    from app.crash.evidence import crash_evidence_gate

    if req.evidence:
        merged = dict(crash.evidence or {})
        merged.update(req.evidence)
        crash.evidence = merged

    gate = crash_evidence_gate.evaluate({
        "crash_type": crash.crash_type,
        "stack_trace": crash.stack_trace,
        "registers": crash.registers,
        "vm_id": crash.vm_id,
        "artifact_url": crash.artifact_url,
        "poc_code": crash.poc_code,
        "evidence": crash.evidence or {},
    })
    if req.classification == CrashClassification.REAL_VULN and not gate["passed"]:
        raise HTTPException(
            status_code=400,
            detail=f"证据不足，不能确认为 real_vuln: {gate['reason']}",
        )

    crash.human_classification = req.classification.value
    crash.is_real_vuln = req.classification.value == "real_vuln"
    crash.exploitability_adjust = req.exploitability_adjust
    crash.priority = req.priority
    crash.notes = req.notes
    crash.evidence_status = gate["status"]
    crash.evidence_gate_reason = gate["reason"]
    crash.confirmed_at = datetime.utcnow()
    await db.flush()
    await db.refresh(crash)
    return crash
