"""Fuzz 任务 - Celery Workers"""
import asyncio
import json
import os
import time
import uuid
from datetime import datetime

from celery.exceptions import SoftTimeLimitExceeded
from app.core.celery_app import celery_app


@celery_app.task(bind=True, name="fuzz.run_syzkaller")
def run_syzkaller_task(self, task_id: str, config: dict):
    """启动 syzkaller Fuzz 任务并持续监控崩溃"""
    from app.fuzz.syzkaller import syzkaller_manager, SyzkallerConfig
    from app.core.harness import harness

    self.update_state(state="PROGRESS", meta={"step": "launching"})

    # 构造 SyzkallerConfig（消费 playbook/hypotheses 生成的 directives）
    directives = config.get("directives") or {}
    syz_config = SyzkallerConfig(
        target_os=config.get("target_os", "linux"),
        target_arch=config.get("target_arch", "amd64"),
        vm_count=config.get("vm_count", config.get("vm_ids", [None])[0] and len(config.get("vm_ids", [])) or 4),
        workdir=config.get("workdir", ""),
        image_path=config.get("image_path", ""),
        kernel_path=config.get("kernel_path", ""),
        focus_syscalls=list(directives.get("focus_syscalls") or []),
        focus_symbols=list(directives.get("focus_symbols") or []),
        directives=directives,
    )

    # 启动 syzkaller
    result = syzkaller_manager.start(task_id, syz_config)
    if not result.get("success"):
        _update_task_failed(task_id, result.get("error", "syzkaller launch failed"))
        return {"task_id": task_id, "status": "failed", "error": result.get("error")}

    # 监控循环
    known_crash_ids: set[str] = set()
    poll_interval = 30  # 秒
    elapsed = 0
    duration_seconds = config.get("duration_hours", 6) * 3600

    try:
        while elapsed < duration_seconds:
            time.sleep(poll_interval)
            elapsed += poll_interval

            # 检查 syzkaller 进程是否还在运行
            status = syzkaller_manager.get_status(task_id)
            if not status.get("running"):
                break

            # 检查任务是否被取消（从 DB 查询）
            if _is_task_cancelled(task_id):
                syzkaller_manager.stop(task_id)
                return {"task_id": task_id, "status": "cancelled"}

            # 收集新崩溃
            crashes = syzkaller_manager.get_crashes(task_id)
            for crash in crashes:
                crash_id = crash.get("crash_id", "")
                if crash_id not in known_crash_ids:
                    known_crash_ids.add(crash_id)
                    _report_crash(task_id, crash, config)

            # 更新进度
            coverage = syzkaller_manager.get_coverage(task_id)
            self.update_state(
                state="PROGRESS",
                meta={
                    "step": "running",
                    "elapsed_seconds": elapsed,
                    "crash_count": len(known_crash_ids),
                    "coverage": coverage,
                },
            )

            # 更新 DB 覆盖率
            if coverage is not None:
                _update_task_coverage(task_id, coverage)

    except SoftTimeLimitExceeded:
        syzkaller_manager.stop(task_id)
        _update_task_failed(task_id, "Task exceeded time limit")
        return {"task_id": task_id, "status": "timeout"}

    # 正常结束
    syzkaller_manager.stop(task_id)
    _update_task_completed(task_id)
    return {
        "task_id": task_id,
        "status": "completed",
        "total_crashes": len(known_crash_ids),
    }


@celery_app.task(bind=True, name="fuzz.collect_coverage")
def collect_coverage(self, task_id: str):
    """收集覆盖率数据"""
    from app.fuzz.syzkaller import syzkaller_manager
    coverage = syzkaller_manager.get_coverage(task_id)
    return {"task_id": task_id, "coverage": coverage or 0.0}


@celery_app.task(bind=True, name="fuzz.run_aflpp")
def run_aflpp_task(self, task_id: str, config: dict):
    """启动 AFL++ Fuzz 任务 (Phase 2)"""
    from app.fuzz.aflpp import aflpp_manager, AFLppConfig

    self.update_state(state="PROGRESS", meta={"step": "launching"})

    directives = config.get("directives") or {}
    input_dir = config.get("input_dir", "/tmp/afl-input")
    output_dir = config.get("output_dir", "/tmp/afl-output")
    dictionary_path = config.get("dictionary") or ""

    if directives:
        from app.fuzz.playbooks import materialize_afl_inputs
        if not dictionary_path:
            dictionary_path = os.path.join(output_dir, f"dict-{task_id}.txt")
        materialize_afl_inputs(directives, input_dir, dictionary_path)

    afl_config = AFLppConfig(
        target_binary=config.get("target_binary", ""),
        input_dir=input_dir,
        output_dir=output_dir,
        args=config.get("args", []),
        timeout=config.get("timeout", 5000),
        memory_limit=config.get("memory_limit", 256),
        dictionary=dictionary_path,
        use_qemu=config.get("use_qemu", False),
        parallel_count=config.get("parallel_count", 1),
    )

    result = aflpp_manager.start(task_id, afl_config)
    return result


@celery_app.task(bind=True, name="fuzz.run_dynamorio")
def run_dynamorio_task(self, task_id: str, config: dict):
    """启动 DynamoRIO Fuzz 任务"""
    from app.fuzz.dynamorio import dynamorio_manager, DynamoRIOConfig

    self.update_state(state="PROGRESS", meta={"step": "launching"})

    dr_config = DynamoRIOConfig(
        target_binary=config.get("target_binary", ""),
        args=config.get("args", []),
        output_dir=config.get("output_dir", f"/tmp/drcov-{task_id}"),
        arch=config.get("arch", "x86_64"),
        timeout=config.get("timeout", 5000),
    )

    result = dynamorio_manager.start(task_id, dr_config)
    return result


@celery_app.task(bind=True, name="fuzz.run_diff_test")
def run_diff_test_task(self, task_id: str, config: dict):
    """执行差分测试任务 (Phase 2)"""
    from app.fuzz.diff_test import diff_tester, DiffTarget

    self.update_state(state="PROGRESS", meta={"step": "running"})

    target_a = DiffTarget(
        name=config["target_a"]["name"],
        binary_path=config["target_a"]["binary_path"],
        vm_id=config["target_a"].get("vm_id", ""),
    )
    target_b = DiffTarget(
        name=config["target_b"]["name"],
        binary_path=config["target_b"]["binary_path"],
        vm_id=config["target_b"].get("vm_id", ""),
    )

    syscalls = config.get("syscalls", ["read", "write", "open", "close"])
    cases = diff_tester.generate_syscall_tests(syscalls)
    diff_tester.add_test_cases(task_id, cases)

    result = diff_tester.run_batch(target_a, target_b, task_id)
    return result


@celery_app.task(bind=True, name="fuzz.collect_cve_data")
def collect_cve_data_task(self, max_cves: int = 500):
    """采集 CVE 数据并存入 RAG 知识库 (Phase 2)"""
    from app.analysis.cve_crawler import cve_pipeline

    self.update_state(state="PROGRESS", meta={"step": "collecting"})
    result = cve_pipeline.run_full_pipeline(max_cves=max_cves)
    return result


# ---- 内部辅助函数 ----

def _is_task_cancelled(task_id: str) -> bool:
    """同步查询任务是否已取消"""
    from sqlalchemy import select, create_engine
    from sqlalchemy.orm import Session
    from app.models.task import Task
    from app.core.config import get_settings

    settings = get_settings()
    engine = create_engine(settings.database_url_sync)
    try:
        with Session(engine) as db:
            task = db.execute(select(Task).where(Task.id == task_id)).scalar_one_or_none()
            return task is not None and task.status in ("cancelled", "failed")
    except Exception:
        return False
    finally:
        engine.dispose()


def _update_task_failed(task_id: str, error_message: str):
    """同步更新任务状态为 failed"""
    from sqlalchemy import select, create_engine
    from sqlalchemy.orm import Session
    from app.models.task import Task
    from app.core.config import get_settings

    settings = get_settings()
    engine = create_engine(settings.database_url_sync)
    try:
        with Session(engine) as db:
            task = db.execute(select(Task).where(Task.id == task_id)).scalar_one_or_none()
            if task:
                task.status = "failed"
                task.error_message = error_message
                task.finished_at = datetime.utcnow()
                _finalize_task_hypotheses(task, task_id, completed=False)
                db.commit()
    except Exception:
        pass
    finally:
        engine.dispose()


def _update_task_completed(task_id: str):
    """同步更新任务状态为 completed"""
    from sqlalchemy import select, create_engine
    from sqlalchemy.orm import Session
    from app.models.task import Task
    from app.core.config import get_settings

    settings = get_settings()
    engine = create_engine(settings.database_url_sync)
    try:
        with Session(engine) as db:
            task = db.execute(select(Task).where(Task.id == task_id)).scalar_one_or_none()
            if task:
                task.status = "completed"
                task.finished_at = datetime.utcnow()
                _finalize_task_hypotheses(task, task_id, completed=True)
                db.commit()
    except Exception:
        pass
    finally:
        engine.dispose()


def _update_task_coverage(task_id: str, coverage: float):
    """同步更新任务覆盖率"""
    from sqlalchemy import select, create_engine
    from sqlalchemy.orm import Session
    from app.models.task import Task
    from app.core.config import get_settings

    settings = get_settings()
    engine = create_engine(settings.database_url_sync)
    try:
        with Session(engine) as db:
            task = db.execute(select(Task).where(Task.id == task_id)).scalar_one_or_none()
            if task:
                task.coverage_percent = coverage
                db.commit()
    except Exception:
        pass
    finally:
        engine.dispose()


def _finalize_task_hypotheses(task, task_id: str, completed: bool):
    """任务结束时回写假设状态"""
    if not task.hypotheses:
        return
    from app.analysis.hypotheses import hypothesis_builder
    try:
        hypotheses = json.loads(task.hypotheses)
    except (TypeError, ValueError):
        return
    if completed:
        updated = hypothesis_builder.mark_task_completed(hypotheses, task_id)
    else:
        updated = hypothesis_builder.mark_task_failed(hypotheses, task_id)
    task.hypotheses = json.dumps(updated, ensure_ascii=False)


def _report_crash(task_id: str, crash: dict, config: dict):
    """上报崩溃到数据库，保留栈/证据/PoC 信息"""
    from sqlalchemy import select, create_engine
    from sqlalchemy.orm import Session
    from app.models.crash import Crash
    from app.models.task import Task
    from app.crash.evidence import crash_evidence_gate
    from app.crash.dedup import compute_stack_hash, find_duplicate_sync
    from app.core.config import get_settings

    settings = get_settings()
    engine = create_engine(settings.database_url_sync)
    crash_id = crash.get("crash_id") or str(uuid.uuid4())[:16]
    try:
        with Session(engine) as db:
            evidence = dict(crash.get("evidence") or {})
            if crash.get("path") and "artifact_path" not in evidence:
                evidence["artifact_path"] = crash["path"]
            stack_trace = crash.get("stack_trace") or []
            registers = crash.get("registers") or {}
            crash_type = crash.get("crash_type") or crash.get("description") or "unknown"
            vm_id = crash.get("vm_id") or "syzkaller"
            stack_hash = (
                crash.get("stack_hash")
                or compute_stack_hash(stack_trace, crash_id)
            )
            gate_input = {
                "crash_type": crash_type,
                "stack_trace": stack_trace,
                "registers": registers,
                "crash_address": crash.get("crash_address"),
                "vm_id": vm_id,
                "artifact_url": crash.get("artifact_url"),
                "poc_code": crash.get("poc_code"),
                "raw_log": crash.get("raw_log"),
                "evidence": evidence,
            }
            gate = crash_evidence_gate.evaluate(gate_input)

            task = db.execute(select(Task).where(Task.id == task_id)).scalar_one_or_none()
            duplicate = find_duplicate_sync(
                db, Crash, task_id, stack_hash, exclude_id=crash_id
            )
            db_crash = Crash(
                id=crash_id,
                task_id=task_id,
                vm_id=vm_id,
                target_os=config.get("target_os", "linux"),
                crash_type=crash_type,
                stack_trace=stack_trace,
                stack_hash=stack_hash,
                registers=registers,
                crash_address=crash.get("crash_address"),
                artifact_url=crash.get("artifact_url"),
                poc_code=crash.get("poc_code"),
                evidence=evidence,
                evidence_status=gate["status"],
                evidence_gate_reason=gate["reason"],
                duplicate_of=duplicate.id if duplicate else None,
                severity=crash.get("severity", "medium"),
            )
            db.add(db_crash)

            # 更新任务崩溃计数
            if task:
                task.crash_count += 1

            db.commit()
    except Exception:
        pass
    finally:
        engine.dispose()

    # 触发 LLM 分类
    try:
        celery_app.send_task(
            "crash.llm_classify_single",
            args=[crash_id],
        )
    except Exception:
        pass
