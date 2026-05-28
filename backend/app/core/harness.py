"""Harness 调度中心 - 任务编排与生命周期管理"""
import uuid
import asyncio
import json
import time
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

            # 根据 OS 和 scope 选择 Fuzz 引擎
            from app.core.os_registry import get_os_config, select_engine
            os_config = get_os_config(task.target_os)
            engine = task.fuzz_engine or select_engine(
                task.target_os, scopes[0] if scopes else "kernel_driver"
            )

            # syzkaller 使用内置 VM 管理，其他引擎需要 libvirt 预创建 VM
            vm_ids = []
            vm_ips = {}
            if engine != "syzkaller":
                vm_ids, vm_ips = await self._provision_vms(task)

            self.active_vms[task_id] = {
                "vm_ids": vm_ids,
                "status": "running",
                "scopes": scopes,
                "engine": engine,
            }

            # 构造 Celery task 参数
            task_config = {
                "target_os": task.target_os,
                "target_family": task.target_family or os_config.family,
                "kernel_version": task.target_kernel_version,
                "scopes": scopes,
                "duration_hours": task.duration_hours,
                "vm_ids": vm_ids,
                "image_path": task.image_path or os_config.image_path,
                "image_format": task.image_format or os_config.image_format,
                "kernel_path": os_config.kernel_path,
                "fuzz_engine": engine,
                "vm_ips": vm_ips,
                "vm_count": task.vm_count,
            }

            # 引擎 → Celery task 映射
            task_name_map = {
                "syzkaller": "fuzz.run_syzkaller",
                "aflpp": "fuzz.run_aflpp",
                "dynamorio": "fuzz.run_dynamorio",
            }
            celery_task_name = task_name_map.get(engine, "fuzz.run_syzkaller")

            celery_app.send_task(
                celery_task_name,
                args=[task_id, task_config],
                task_id=f"fuzz-{task_id}",
            )

            # WebSocket 推送
            await broadcast_task_status(task_id, "running", {
                "vm_ids": vm_ids,
                "scopes": scopes,
                "engine": engine,
            })

            return {"task_id": task_id, "status": "running", "vm_ids": vm_ids, "engine": engine}

    async def _provision_vms(self, task) -> tuple[list[str], dict[str, str]]:
        """为非 syzkaller 引擎创建 VM 并部署 Agent"""
        vm_ids = []
        vm_ips = {}

        for i in range(min(task.vm_count, settings.fuzz_vm_pool_size)):
            vm_name = f"bughunter-{task.id[:8]}-{i}"
            image_path = task.image_path or ""

            if not image_path:
                vm_ids.append(vm_name)
                continue

            try:
                from app.vm.manager import vm_manager
                result = vm_manager.create_vm(
                    vm_name=vm_name,
                    image_path=image_path,
                    memory_mb=2048,
                    vcpus=2,
                )
                if result.get("success"):
                    vm_ids.append(vm_name)
                    # 等待 VM 启动并获取 IP
                    for _ in range(30):
                        time.sleep(2)
                        ip = vm_manager.get_vm_ip(vm_name)
                        if ip:
                            vm_ips[vm_name] = ip
                            # 部署 Agent
                            try:
                                from app.vm.agent import agent_manager
                                asyncio.get_event_loop().run_until_complete(
                                    agent_manager.deploy_agent(
                                        vm_ip=ip,
                                        vm_id=vm_name,
                                        target_os=task.target_os,
                                    )
                                )
                            except Exception as e:
                                print(f"[Harness] Agent deploy failed for {vm_name}: {e}")
                            break
            except Exception as e:
                print(f"[Harness] VM creation failed for {vm_name}: {e}")

        return vm_ids, vm_ips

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
                vm_info = self.active_vms[task_id]
                # 非 syzkaller 引擎需要清理 libvirt VM
                if vm_info.get("engine") != "syzkaller":
                    self._cleanup_vms(vm_info.get("vm_ids", []))
                del self.active_vms[task_id]

            await broadcast_task_status(task_id, "cancelled")
            return {"task_id": task_id, "status": "cancelled"}

    def _cleanup_vms(self, vm_ids: list[str]):
        """销毁 VM 实例"""
        try:
            from app.vm.manager import vm_manager
            for vm_name in vm_ids:
                vm_manager.destroy_vm(vm_name)
        except Exception as e:
            print(f"[Harness] VM cleanup error: {e}")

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
                crash_address=crash_data.get("crash_address"),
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
                "engine": vm_info.get("engine"),
                "started_at": task.started_at.isoformat() if task.started_at else None,
            }


# 全局单例
harness = Harness()
