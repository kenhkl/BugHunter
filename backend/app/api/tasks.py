"""任务管理 API"""
from fastapi import APIRouter, Depends, HTTPException, Query, BackgroundTasks
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func
from app.core.database import get_db
from app.core.harness import harness
from app.models.task import Task, TaskStatus
from app.schemas.task import TaskCreate, TaskResponse, TaskListResponse

router = APIRouter(prefix="/api/tasks", tags=["tasks"])


@router.post("", response_model=TaskResponse, status_code=201)
async def create_task(req: TaskCreate, db: AsyncSession = Depends(get_db)):
    """创建并启动 Fuzz 任务"""
    import json
    task = Task(
        target_os=req.target_os.value,
        target_kernel_version=req.target_kernel_version,
        scopes=json.dumps([s.value for s in req.scopes]),
        duration_hours=req.duration_hours,
        vm_count=req.vm_count,
    )
    db.add(task)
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
):
    """获取任务列表"""
    query = select(Task)
    if status:
        query = query.where(Task.status == status)
    query = query.order_by(Task.created_at.desc())

    total_query = select(func.count()).select_from(Task)
    if status:
        total_query = total_query.where(Task.status == status)

    total = (await db.execute(total_query)).scalar() or 0
    running = (await db.execute(
        select(func.count()).select_from(Task).where(Task.status == TaskStatus.RUNNING.value)
    )).scalar() or 0
    completed = (await db.execute(
        select(func.count()).select_from(Task).where(Task.status == TaskStatus.COMPLETED.value)
    )).scalar() or 0

    result = await db.execute(query.offset(offset).limit(limit))
    tasks = result.scalars().all()

    return TaskListResponse(
        tasks=[TaskResponse.model_validate(t) for t in tasks],
        total=total,
        running=running,
        completed=completed,
    )


@router.get("/{task_id}", response_model=TaskResponse)
async def get_task(task_id: str, db: AsyncSession = Depends(get_db)):
    """获取单个任务详情"""
    result = await db.execute(select(Task).where(Task.id == task_id))
    task = result.scalar_one_or_none()
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")
    return task


@router.post("/{task_id}/start")
async def start_task(task_id: str, db: AsyncSession = Depends(get_db)):
    """启动或重启任务"""
    result = await db.execute(select(Task).where(Task.id == task_id))
    task = result.scalar_one_or_none()
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")

    harness_result = await harness.start_task(task_id)
    if "error" in harness_result:
        raise HTTPException(status_code=400, detail=harness_result["error"])
    return harness_result


@router.post("/{task_id}/stop")
async def stop_task(task_id: str, db: AsyncSession = Depends(get_db)):
    """停止任务"""
    result = await db.execute(select(Task).where(Task.id == task_id))
    task = result.scalar_one_or_none()
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")

    harness_result = await harness.stop_task(task_id)
    return harness_result


@router.delete("/{task_id}")
async def delete_task(task_id: str, db: AsyncSession = Depends(get_db)):
    """删除任务（先停止再删除）"""
    result = await db.execute(select(Task).where(Task.id == task_id))
    task = result.scalar_one_or_none()
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")

    # 如果正在运行，先停止
    if task.status == TaskStatus.RUNNING.value:
        await harness.stop_task(task_id)

    await db.delete(task)
    await db.flush()
    return {"status": "deleted", "task_id": task_id}
