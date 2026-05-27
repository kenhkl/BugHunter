"""Harness 调度中心 - 任务编排与生命周期管理"""
import uuid
import asyncio
import json
from datetime import datetime
from typing import Optional
from app.core.config import get_settings
from app.core.celery_app import celery_app
from app.api.ws import broadcast_task_status, broadcast_crash_event

settings = get_settings()


class Harness:
    """BugHunter 核心调度中心"""

    def __init__(self):
        self.active_vms: dict[str, dict] = {}  # task_id -> {vm_ids: [...], status: ...}

    async def start_task(self, task_id: str):
        """启动 Fuzz 任务"""
        from sqlalchemy import select
        from app.core.database import async_session
        from app.models.task import Task, TaskStatus
        async with async_session() as db:
            result = await db.execute(select(Task).where(Task.id == task_id))
            task = result.scalar_one_or_none()
            if not task or task.status != TaskStatus.PENDING.value:
                return {"error": "Task not found or not in pending state"}

            # 更新状态
            task.status = TaskStatus.RUNNING.value
            task.started_at = datetime.utcnow()
            await db.commit()

            # 解析 scope
            scopes = json.loads(task.scopes) if task.scopes else ["kernel_driver"]

            # 分配 VM
            vm_ids = []
            for i in range(min(task.vm_count, settings.fuzz_vm_pool_size)):
                vm_id = f"vm-{task_id[:8]}-{i}"
                vm_ids.append(vm_id)

            self.active_vms[task_id] = {
                "vm_ids": vm_ids,
                "status": "running",
                "scopes": scopes,
            }

            # 根据 OS 和 scope 选择 Fuzz 引擎
            from app.core.os_registry import get_os_config, select_engine
            os_config = get_os_config(task.target_os)
            engine = task.fuzz_engine or select_engine(
                task.target_os, scopes[0] if scopes else "kernel_driver"
            )

            # 引擎 → Celery task 映射
            task_name_map = {
                "syzkaller": "fuzz.run_syzkaller",
                "aflpp": "fuzz.run_aflpp",
                "dynamorio": "fuzz.run_dynamorio",
            }
            celery_task_name = task_name_map.get(engine, "fuzz.run_syzkaller")

            celery_app.send_task(
                celery_task_name,
                args=[task_id, {
                    "target_os": task.target_os,
                    "target_family": task.target_family or os_config.family,
                    "kernel_version": task.target_kernel_version,
                    "scopes": scopes,
                    "duration_hours": task.duration_hours,
                    "vm_ids": vm_ids,
                    "image_path": task.image_path or os_config.image_path,
                    "image_format": task.image_format or os_config.image_format,
                    "fuzz_engine": engine,
                }],
                task_id=f"fuzz-{task_id}",
            )

            # WebSocket 推送
            await broadcast_task_status(task_id, "running", {
                "vm_ids": vm_ids,
                "scopes": scopes,
            })

            return {"task_id": task_id, "status": "running", "vm_ids": vm_ids}

    async def stop_task(self, task_id: str):
        """停止任务"""
        from sqlalchemy import select
        from app.core.database import async_session
        from app.models.task import Task, TaskStatus
        async with async_session() as db:
            result = await db.execute(select(Task).where(Task.id == task_id))
            task = result.scalar_one_or_none()
            if not task:
                return {"error": "Task not found"}

            task.status = TaskStatus.CANCELLED.value
            task.finished_at = datetime.utcnow()
            await db.commit()

            # 撤销 Celery 任务
            celery_app.control.revoke(f"fuzz-{task_id}", terminate=True)

            # 清理 VM
            if task_id in self.active_vms:
                del self.active_vms[task_id]

            await broadcast_task_status(task_id, "cancelled")
            return {"task_id": task_id, "status": "cancelled"}

    async def report_crash(self, task_id: str, crash_data: dict):
        """上报崩溃事件"""
        crash_data["task_id"] = task_id

        # 存储到数据库
        from sqlalchemy import select
        from app.core.database import async_session
        from app.models.crash import Crash
        from app.models.task import Task
        async with async_session() as db:
            crash = Crash(
                id=crash_data.get("crash_id", str(uuid.uuid4())),
                task_id=task_id,
                vm_id=crash_data.get("vm_id", ""),
                target_os=crash_data.get("target_os", ""),
                crash_type=crash_data.get("crash_type"),
                stack_trace=crash_data.get("stack_trace", []),
                stack_hash=crash_data.get("stack_hash", ""),
                registers=crash_data.get("registers", {}),
                severity=crash_data.get("severity", "medium"),
            )
            db.add(crash)

            # 更新任务崩溃计数
            result = await db.execute(select(Task).where(Task.id == task_id))
            task = result.scalar_one_or_none()
            if task:
                task.crash_count += 1

            await db.commit()

        # WebSocket 推送
        await broadcast_crash_event(task_id, {
            "crash_id": crash_data["crash_id"],
            "crash_type": crash_data.get("crash_type"),
            "severity": crash_data.get("severity"),
        })

        # 触发 LLM 分类
        celery_app.send_task(
            "crash.llm_classify_single",
            args=[crash_data.get("crash_id")],
        )

        return {"status": "ok", "crash_id": crash_data.get("crash_id")}

    async def get_task_status(self, task_id: str):
        """获取任务状态"""
        from sqlalchemy import select
        from app.core.database import async_session
        from app.models.task import Task
        async with async_session() as db:
            result = await db.execute(select(Task).where(Task.id == task_id))
            task = result.scalar_one_or_none()
            if not task:
                return None

            vm_info = self.active_vms.get(task_id, {})
            return {
                "task_id": task.id,
                "status": task.status,
                "target_os": task.target_os,
                "crash_count": task.crash_count,
                "coverage_percent": task.coverage_percent,
                "vm_ids": vm_info.get("vm_ids", []),
                "started_at": task.started_at.isoformat() if task.started_at else None,
            }


# 全局单例
harness = Harness()
