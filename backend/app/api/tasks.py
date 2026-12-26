"""任务管理 API"""
import json
import os
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func
from app.api.deps import get_tenant_id, tenant_scope_condition
from app.core.database import get_db
from app.core.harness import harness
from app.models.task import Task, TaskStatus
from app.models.tenant import TaskTenant
from app.schemas.task import (
    TaskCreate, TaskResponse, TaskHypothesesUpdate, TaskListResponse,
    OSInfo, OSListResponse, CustomOSRequest,
)

router = APIRouter(prefix="/api/tasks", tags=["tasks"])


def _scope(tenant_id: str):
    return tenant_scope_condition(tenant_id, TaskTenant.tenant_id, TaskTenant.task_id)


async def _get_scoped_task(db: AsyncSession, task_id: str, tenant_id: str):
    result = await db.execute(
        select(Task)
        .outerjoin(TaskTenant, Task.id == TaskTenant.task_id)
        .where(Task.id == task_id, _scope(tenant_id))
    )
    return result.scalar_one_or_none()


# ===== OS 管理端点 =====

@router.get("/os/presets", response_model=OSListResponse)
async def list_os_presets():
    """列出可用 OS 预置"""
    from app.core.os_registry import list_all
    all_os = list_all()
    presets = [
        OSInfo(
            os_id=p.os_id,
            display_name=p.display_name,
            family=p.family,
            has_image=bool(p.image_path),
        )
        for p in all_os
    ]
    custom_count = sum(1 for p in all_os if not p.notes and p.os_id not in {
        "linux_5.15", "linux_6.1", "linux_6.6",
        "openeuler_22.03", "openeuler_24.03",
        "windows_10", "windows_11", "windows_server_2022",
        "macos_14", "macos_15",
    })
    return OSListResponse(presets=presets, custom_count=custom_count)


@router.post("/os/register")
async def register_custom_os(req: CustomOSRequest):
    """注册自定义操作系统"""
    from app.core.os_registry import register_custom_os
    preset = register_custom_os(
        os_id=req.os_id,
        display_name=req.display_name,
        family=req.family,
        image_path=req.image_path,
        kernel_path=req.kernel_path,
        image_format=req.image_format,
        arch=req.arch,
    )
    return {
        "os_id": preset.os_id,
        "family": preset.family,
        "default_engine": preset.default_engine,
    }


@router.post("/os/set-image")
async def set_os_image(
    os_id: str = Query(...),
    image_path: str = Query(...),
):
    """设置 OS 的本地镜像路径"""
    from app.core.os_registry import update_image_path
    if not os.path.exists(image_path):
        raise HTTPException(status_code=400, detail=f"Image file not found: {image_path}")
    update_image_path(os_id, image_path)
    return {"os_id": os_id, "image_path": image_path}


@router.post("/os/set-kernel")
async def set_os_kernel(
    os_id: str = Query(...),
    kernel_path: str = Query(...),
):
    """设置 OS 的内核路径"""
    from app.core.os_registry import update_kernel_path
    if not os.path.exists(kernel_path):
        raise HTTPException(status_code=400, detail=f"Kernel file not found: {kernel_path}")
    update_kernel_path(os_id, kernel_path)
    return {"os_id": os_id, "kernel_path": kernel_path}


# ===== 任务 CRUD 端点 =====

@router.post("", response_model=TaskResponse, status_code=201)
async def create_task(
    req: TaskCreate,
    db: AsyncSession = Depends(get_db),
    tenant_id: str = Depends(get_tenant_id),
):
    """创建并启动 Fuzz 任务"""
    # 从 OS 注册表获取配置
    from app.core.os_registry import get_os_config, select_engine
    from app.analysis.hypotheses import hypothesis_builder
    os_config = get_os_config(req.target_os)

    # 确定 Fuzz 引擎
    engine = req.fuzz_engine or select_engine(
        req.target_os,
        req.scopes[0].value if req.scopes else "kernel_driver",
    )

    task = Task(
        target_os=req.target_os,
        target_family=req.target_family or os_config.family,
        target_kernel_version=req.target_kernel_version,
        scopes=json.dumps([s.value for s in req.scopes]),
        mode=req.mode.value,
        hypotheses=json.dumps(
            [hypothesis_builder.normalize(h) for h in req.hypotheses],
            ensure_ascii=False,
        ),
        duration_hours=req.duration_hours,
        vm_count=req.vm_count,
        image_path=req.image_path or os_config.image_path,
        image_format=req.image_format or os_config.image_format,
        fuzz_engine=engine,
    )
    db.add(task)
    await db.flush()
    db.add(TaskTenant(task_id=task.id, tenant_id=tenant_id))
    await db.flush()
    await db.refresh(task)

    # 通过 Harness 启动任务
    result = await harness.start_task(task.id)
    if "error" in result:
        raise HTTPException(status_code=400, detail=result["error"])

    return task


@router.get("", response_model=TaskListResponse)
async def list_tasks(
    status: str | None = Query(None),
    limit: int = Query(50, le=100),
    offset: int = Query(0),
    db: AsyncSession = Depends(get_db),
    tenant_id: str = Depends(get_tenant_id),
):
    """获取任务列表"""
    query = (
        select(Task)
        .outerjoin(TaskTenant, Task.id == TaskTenant.task_id)
        .where(_scope(tenant_id))
    )
    total_query = (
        select(func.count())
        .select_from(Task)
        .outerjoin(TaskTenant, Task.id == TaskTenant.task_id)
        .where(_scope(tenant_id))
    )
    running_query = (
        select(func.count())
        .select_from(Task)
        .outerjoin(TaskTenant, Task.id == TaskTenant.task_id)
        .where(_scope(tenant_id), Task.status == TaskStatus.RUNNING.value)
    )
    completed_query = (
        select(func.count())
        .select_from(Task)
        .outerjoin(TaskTenant, Task.id == TaskTenant.task_id)
        .where(_scope(tenant_id), Task.status == TaskStatus.COMPLETED.value)
    )
    if status:
        query = query.where(Task.status == status)
        total_query = total_query.where(Task.status == status)
    query = query.order_by(Task.created_at.desc())

    total = (await db.execute(total_query)).scalar() or 0
    running = (await db.execute(running_query)).scalar() or 0
    completed = (await db.execute(completed_query)).scalar() or 0

    result = await db.execute(query.offset(offset).limit(limit))
    tasks = result.scalars().all()

    return TaskListResponse(
        tasks=[TaskResponse.model_validate(t) for t in tasks],
        total=total,
        running=running,
        completed=completed,
    )


@router.get("/{task_id}", response_model=TaskResponse)
async def get_task(
    task_id: str,
    db: AsyncSession = Depends(get_db),
    tenant_id: str = Depends(get_tenant_id),
):
    """获取单个任务详情"""
    task = await _get_scoped_task(db, task_id, tenant_id)
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")
    return task


@router.get("/{task_id}/hypotheses")
async def get_task_hypotheses(
    task_id: str,
    db: AsyncSession = Depends(get_db),
    tenant_id: str = Depends(get_tenant_id),
):
    """获取任务的攻击假设"""
    task = await _get_scoped_task(db, task_id, tenant_id)
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")
    return {
        "task_id": task.id,
        "mode": task.mode,
        "hypotheses": json.loads(task.hypotheses or "[]"),
    }


@router.post("/{task_id}/hypotheses")
async def update_task_hypotheses(
    task_id: str,
    req: TaskHypothesesUpdate,
    db: AsyncSession = Depends(get_db),
    tenant_id: str = Depends(get_tenant_id),
):
    """追加/替换任务的攻击假设（用于白/灰盒分析结果回填）"""
    from app.analysis.hypotheses import hypothesis_builder

    task = await _get_scoped_task(db, task_id, tenant_id)
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")

    existing = json.loads(task.hypotheses or "[]")
    incoming = [hypothesis_builder.normalize(h) for h in req.hypotheses]
    if req.replace:
        merged = hypothesis_builder.merge([], incoming)
    else:
        merged = hypothesis_builder.merge(existing, incoming)

    if task.mode in ("graybox", "whitebox") and not merged:
        raise HTTPException(
            status_code=400,
            detail="graybox/whitebox 任务至少需要一条假设",
        )

    task.hypotheses = json.dumps(merged, ensure_ascii=False)
    await db.flush()
    await db.refresh(task)
    return {"task_id": task.id, "mode": task.mode, "hypotheses": merged}


@router.post("/{task_id}/start")
async def start_task(
    task_id: str,
    db: AsyncSession = Depends(get_db),
    tenant_id: str = Depends(get_tenant_id),
):
    """启动或重启任务"""
    task = await _get_scoped_task(db, task_id, tenant_id)
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")

    harness_result = await harness.start_task(task_id)
    if "error" in harness_result:
        raise HTTPException(status_code=400, detail=harness_result["error"])
    return harness_result


@router.post("/{task_id}/stop")
async def stop_task(
    task_id: str,
    db: AsyncSession = Depends(get_db),
    tenant_id: str = Depends(get_tenant_id),
):
    """停止任务"""
    task = await _get_scoped_task(db, task_id, tenant_id)
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")

    harness_result = await harness.stop_task(task_id)
    return harness_result


@router.delete("/{task_id}")
async def delete_task(
    task_id: str,
    db: AsyncSession = Depends(get_db),
    tenant_id: str = Depends(get_tenant_id),
):
    """删除任务（先停止再删除）"""
    task = await _get_scoped_task(db, task_id, tenant_id)
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")

    # 如果正在运行，先停止
    if task.status == TaskStatus.RUNNING.value:
        await harness.stop_task(task_id)

    mapping = await db.get(TaskTenant, task_id)
    if mapping:
        await db.delete(mapping)
    await db.delete(task)
    await db.flush()
    return {"status": "deleted", "task_id": task_id}
