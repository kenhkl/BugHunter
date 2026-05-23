"""Fuzz 任务 - Celery Workers"""
from app.core.celery_app import celery_app
import asyncio
import time


@celery_app.task(bind=True, name="fuzz.run_syzkaller")
def run_syzkaller_task(self, task_id: str, config: dict):
    """启动 syzkaller Fuzz 任务"""
    # Phase 1: Placeholder - syzkaller 进程管理将在 phase1-fuzz 中完善
    self.update_state(state="PROGRESS", meta={"step": "launching"})
    time.sleep(2)
    return {"task_id": task_id, "status": "launched"}


@celery_app.task(bind=True, name="fuzz.collect_coverage")
def collect_coverage(self, vm_id: str):
    """收集覆盖率数据"""
    self.update_state(state="PROGRESS", meta={"vm_id": vm_id})
    time.sleep(1)
    return {"vm_id": vm_id, "coverage": 0.0}
