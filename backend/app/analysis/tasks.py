"""AI 分析 Celery 任务"""
from app.core.celery_app import celery_app


@celery_app.task(name="analysis.generate_report")
def generate_report(crash_id: str, context: dict = None):
    """为崩溃生成报告草稿"""
    return {
        "crash_id": crash_id,
        "report": {
            "title": "",
            "vuln_summary": "",
            "reproduce_steps": "",
            "root_cause": "",
            "fix_suggestion": "",
            "exploitability_score": 0.0,
        },
    }


@celery_app.task(name="analysis.angr_explore")
def angr_explore_task(task_id: str, binary_path: str, config: dict = None):
    """angr 符号执行路径探索 (Phase 3)"""
    from app.analysis.angr_bridge import angr_bridge, AngrConfig

    load_config = AngrConfig(
        target_binary=binary_path,
        arch=config.get("arch", "x86_64") if config else "x86_64",
    )
    load_result = angr_bridge.load_binary(load_config)
    if not load_result.get("success"):
        return load_result

    explore_config = AngrConfig(
        target_binary=binary_path,
        max_steps=config.get("max_steps", 100) if config else 100,
        find_addrs=config.get("find_addrs", []) if config else [],
        avoid_addrs=config.get("avoid_addrs", []) if config else [],
    )
    return angr_bridge.explore_paths(load_result["task_id"], explore_config)


@celery_app.task(name="analysis.ghidra_decompile")
def ghidra_decompile_task(task_id: str, binary_path: str, config: dict = None):
    """Ghidra 反编译任务 (Phase 3)"""
    from app.analysis.ghidra import ghidra_headless, GhidraConfig

    decompile_config = GhidraConfig(
        target_binary=binary_path,
        decompile_functions=config.get("functions", []) if config else [],
        max_functions=config.get("max_functions", 50) if config else 50,
    )
    return ghidra_headless.decompile(decompile_config)


@celery_app.task(name="analysis.generate_poc")
def generate_poc_task(crash_id: str, crash_data: dict, poc_type: str = "c_source"):
    """PoC 自动生成任务 (Phase 3)"""
    from app.analysis.poc_generator import poc_generator, PoCType

    type_map = {
        "c_source": PoCType.C_SOURCE,
        "syzkaller": PoCType.SYZKALLER,
        "python": PoCType.PYTHON,
    }
    result = poc_generator.generate(
        crash=crash_data,
        poc_type=type_map.get(poc_type, PoCType.C_SOURCE),
    )
    return {
        "crash_id": crash_id,
        "poc_id": result.poc_id,
        "code": result.code,
        "confidence": result.confidence,
    }
