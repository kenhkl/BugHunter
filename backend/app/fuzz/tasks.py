"""Fuzz 任务 - Celery Workers"""
from app.core.celery_app import celery_app
import time


@celery_app.task(bind=True, name="fuzz.run_syzkaller")
def run_syzkaller_task(self, task_id: str, config: dict):
    """启动 syzkaller Fuzz 任务"""
    self.update_state(state="PROGRESS", meta={"step": "launching"})
    time.sleep(2)
    return {"task_id": task_id, "status": "launched"}


@celery_app.task(bind=True, name="fuzz.collect_coverage")
def collect_coverage(self, vm_id: str):
    """收集覆盖率数据"""
    self.update_state(state="PROGRESS", meta={"vm_id": vm_id})
    time.sleep(1)
    return {"vm_id": vm_id, "coverage": 0.0}


@celery_app.task(bind=True, name="fuzz.run_aflpp")
def run_aflpp_task(self, task_id: str, config: dict):
    """启动 AFL++ Fuzz 任务 (Phase 2)"""
    from app.fuzz.aflpp import aflpp_manager, AFLppConfig

    self.update_state(state="PROGRESS", meta={"step": "launching"})

    afl_config = AFLppConfig(
        target_binary=config.get("target_binary", ""),
        input_dir=config.get("input_dir", "/tmp/afl-input"),
        output_dir=config.get("output_dir", "/tmp/afl-output"),
        args=config.get("args", []),
        timeout=config.get("timeout", 5000),
        memory_limit=config.get("memory_limit", 256),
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
