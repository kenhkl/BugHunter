"""Phase 3 API 端点

提供 angr 符号执行、Ghidra 反编译、PoC 生成、Intel PT、ARM64 的 REST API。
"""
from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field
from typing import Optional

router = APIRouter(prefix="/api/phase3", tags=["phase3"])


# ===== angr 符号执行 =====

class AngrLoadRequest(BaseModel):
    target_binary: str
    arch: str = "x86_64"
    base_addr: int = None
    load_libs: bool = False


class AngrExploreRequest(BaseModel):
    task_id: str
    max_steps: int = Field(default=100, ge=1, le=10000)
    strategy: str = "bfs"  # dfs | bfs | errors
    find_addrs: list[int] = []
    avoid_addrs: list[int] = []
    stdin_size: int = Field(default=64, ge=0, le=4096)


class AngrSolveRequest(BaseModel):
    task_id: str
    target_addr: int


@router.post("/angr/load")
async def angr_load(req: AngrLoadRequest):
    """加载二进制到 angr"""
    from app.analysis.angr_bridge import angr_bridge, AngrConfig, ExplorationStrategy

    strategy_map = {
        "dfs": ExplorationStrategy.DFS,
        "bfs": ExplorationStrategy.BFS,
        "errors": ExplorationStrategy.ERRORS,
    }

    config = AngrConfig(
        target_binary=req.target_binary,
        arch=req.arch,
        base_addr=req.base_addr,
        load_libs=req.load_libs,
    )
    result = angr_bridge.load_binary(config)
    if not result.get("success"):
        raise HTTPException(status_code=400, detail=result.get("error"))
    return result


@router.post("/angr/explore")
async def angr_explore(req: AngrExploreRequest):
    """执行符号执行路径探索"""
    from app.analysis.angr_bridge import angr_bridge, AngrConfig, ExplorationStrategy

    strategy_map = {
        "dfs": ExplorationStrategy.DFS,
        "bfs": ExplorationStrategy.BFS,
        "errors": ExplorationStrategy.ERRORS,
    }

    config = AngrConfig(
        target_binary="",
        max_steps=req.max_steps,
        strategy=strategy_map.get(req.strategy, ExplorationStrategy.BFS),
        find_addrs=req.find_addrs,
        avoid_addrs=req.avoid_addrs,
        stdin_size=req.stdin_size,
    )
    result = angr_bridge.explore_paths(req.task_id, config)
    if not result.get("success"):
        raise HTTPException(status_code=400, detail=result.get("error"))
    return result


@router.post("/angr/solve")
async def angr_solve(req: AngrSolveRequest):
    """求解到达指定地址的输入"""
    from app.analysis.angr_bridge import angr_bridge

    result = angr_bridge.solve_for_input(req.task_id, req.target_addr)
    if not result.get("success"):
        raise HTTPException(status_code=400, detail=result.get("error"))
    return result


@router.get("/angr/{task_id}/cfg")
async def angr_cfg(task_id: str):
    """获取控制流图"""
    from app.analysis.angr_bridge import angr_bridge
    return angr_bridge.get_cfg(task_id)


@router.get("/angr/{task_id}/result")
async def angr_result(task_id: str):
    """获取分析结果"""
    from app.analysis.angr_bridge import angr_bridge
    return angr_bridge.get_result(task_id)


@router.post("/angr/{task_id}/cleanup")
async def angr_cleanup(task_id: str):
    """清理项目资源"""
    from app.analysis.angr_bridge import angr_bridge
    angr_bridge.cleanup(task_id)
    return {"status": "cleaned"}


# ===== Ghidra 反编译 =====

class GhidraDecompileRequest(BaseModel):
    target_binary: str
    arch: str = ""
    decompile_functions: list[str] = []
    max_functions: int = Field(default=50, ge=1, le=500)
    analysis_timeout: int = Field(default=300, ge=30, le=3600)


class GhidraLLMAnalysisRequest(BaseModel):
    task_id: str
    crash_id: str = ""
    crash_type: str = ""
    crash_address: str = ""


@router.post("/ghidra/decompile")
async def ghidra_decompile(req: GhidraDecompileRequest):
    """执行 Ghidra 反编译"""
    from app.analysis.ghidra import ghidra_headless, GhidraConfig

    config = GhidraConfig(
        target_binary=req.target_binary,
        arch=req.arch,
        decompile_functions=req.decompile_functions,
        max_functions=req.max_functions,
        analysis_timeout=req.analysis_timeout,
    )
    result = ghidra_headless.decompile(config)
    if not result.get("success"):
        raise HTTPException(status_code=400, detail=result.get("error"))
    return result


@router.post("/ghidra/analyze")
async def ghidra_analyze(req: GhidraLLMAnalysisRequest):
    """LLM 分析反编译结果"""
    from app.analysis.ghidra import ghidra_headless

    crash = {
        "crash_type": req.crash_type,
        "crash_address": req.crash_address,
    } if req.crash_type else None

    result = ghidra_headless.analyze_with_llm(req.task_id, crash)
    if not result.get("success"):
        raise HTTPException(status_code=400, detail=result.get("error"))
    return result


@router.get("/ghidra/{task_id}/context")
async def ghidra_context(task_id: str, function: str = None):
    """获取反编译代码上下文"""
    from app.analysis.ghidra import ghidra_headless
    context = ghidra_headless.get_decompiled_context(task_id, function)
    return {"task_id": task_id, "context": context}


@router.get("/ghidra/{task_id}/result")
async def ghidra_result(task_id: str):
    """获取反编译结果"""
    from app.analysis.ghidra import ghidra_headless
    return ghidra_headless.get_result(task_id)


# ===== PoC 生成 =====

class PoCGenerateRequest(BaseModel):
    crash_id: str
    crash_type: str
    crash_address: str = ""
    target_os: str = "linux"
    stack_trace: list[dict] = []
    poc_type: str = "c_source"  # c_source | syzkaller | python
    trigger_function: str = ""


class PoCFromAngrRequest(BaseModel):
    crash_id: str
    crash_type: str
    angr_task_id: str
    poc_type: str = "c_source"


@router.post("/poc/generate")
async def poc_generate(req: PoCGenerateRequest):
    """生成 PoC 代码"""
    from app.analysis.poc_generator import poc_generator, PoCType

    type_map = {
        "c_source": PoCType.C_SOURCE,
        "syzkaller": PoCType.SYZKALLER,
        "python": PoCType.PYTHON,
    }

    crash = {
        "crash_id": req.crash_id,
        "crash_type": req.crash_type,
        "crash_address": req.crash_address,
        "target_os": req.target_os,
        "stack_trace": req.stack_trace,
    }

    result = poc_generator.generate(
        crash=crash,
        poc_type=type_map.get(req.poc_type, PoCType.C_SOURCE),
    )

    return {
        "poc_id": result.poc_id,
        "poc_type": result.poc_type.value,
        "code": result.code,
        "description": result.description,
        "confidence": result.confidence,
        "compile_flags": result.compile_flags,
        "run_instructions": result.run_instructions,
        "limitations": result.limitations,
    }


@router.post("/poc/from-angr")
async def poc_from_angr(req: PoCFromAngrRequest):
    """基于 angr 求解结果生成 PoC"""
    from app.analysis.poc_generator import poc_generator, PoCType
    from app.analysis.angr_bridge import angr_bridge

    angr_result = angr_bridge.get_result(req.angr_task_id)
    if not angr_result.get("success"):
        raise HTTPException(status_code=400, detail="No angr result found")

    # 取第一个 found path 的输入
    found = angr_result.get("found", [])
    trigger_input = b""
    if found:
        input_hex = found[0].get("input_hex", "")
        if input_hex:
            trigger_input = bytes.fromhex(input_hex)

    crash = {
        "crash_id": req.crash_id,
        "crash_type": req.crash_type,
        "stack_trace": [],
    }

    type_map = {
        "c_source": PoCType.C_SOURCE,
        "syzkaller": PoCType.SYZKALLER,
        "python": PoCType.PYTHON,
    }

    result = poc_generator.generate_from_angr(
        crash=crash,
        angr_input=trigger_input,
        poc_type=type_map.get(req.poc_type, PoCType.C_SOURCE),
    )

    return {
        "poc_id": result.poc_id,
        "poc_type": result.poc_type.value,
        "code": result.code,
        "description": result.description,
        "confidence": result.confidence,
    }


# ===== Intel PT =====

class IntelPTRecordRequest(BaseModel):
    target_binary: str
    args: list[str] = []
    output_dir: str = ""
    timeout: int = Field(default=5000, ge=100, le=60000)


@router.post("/intel-pt/record")
async def intel_pt_record(req: IntelPTRecordRequest):
    """使用 Intel PT 录制执行"""
    from app.fuzz.intel_pt import intel_pt_manager, IntelPTConfig
    import uuid

    task_id = str(uuid.uuid4())[:8]
    config = IntelPTConfig(
        target_binary=req.target_binary,
        args=req.args,
        output_dir=req.output_dir,
        timeout=req.timeout,
    )
    result = intel_pt_manager.record(task_id, config)
    if not result.get("success"):
        raise HTTPException(status_code=400, detail=result.get("error"))
    return result


@router.get("/intel-pt/status")
async def intel_pt_status():
    """检查 Intel PT 可用性"""
    from app.fuzz.intel_pt import intel_pt_manager
    return intel_pt_manager.get_cpu_info()


@router.get("/intel-pt/{task_id}/coverage")
async def intel_pt_coverage(task_id: str, trace_file: str = None):
    """解码 Intel PT 覆盖率"""
    from app.fuzz.intel_pt import intel_pt_manager
    result = intel_pt_manager.decode_coverage(task_id, trace_file)
    if not result.get("success"):
        raise HTTPException(status_code=400, detail=result.get("error"))
    return result


# ===== ARM64 =====

class ARM64StartRequest(BaseModel):
    name: str
    kernel_image: str = ""
    rootfs_image: str = ""
    cpu_model: str = "cortex-a72"
    smp_count: int = Field(default=4, ge=1, le=16)
    memory_mb: int = Field(default=2048, ge=256, le=65536)
    use_kvm: bool = False


@router.post("/arm64/vm/start")
async def arm64_vm_start(req: ARM64StartRequest):
    """启动 ARM64 VM"""
    from app.fuzz.arm64 import arm64_manager, ARM64Target, ARM64Board
    import uuid

    task_id = str(uuid.uuid4())[:8]
    target = ARM64Target(
        name=req.name,
        kernel_image=req.kernel_image,
        rootfs_image=req.rootfs_image,
        cpu_model=req.cpu_model,
        smp_count=req.smp_count,
        memory_mb=req.memory_mb,
        use_kvm=req.use_kvm,
    )
    result = arm64_manager.start_vm(task_id, target)
    if not result.get("success"):
        raise HTTPException(status_code=400, detail=result.get("error"))
    return result


@router.post("/arm64/vm/{task_id}/stop")
async def arm64_vm_stop(task_id: str):
    """停止 ARM64 VM"""
    from app.fuzz.arm64 import arm64_manager
    result = arm64_manager.stop_vm(task_id)
    if not result.get("success"):
        raise HTTPException(status_code=404, detail=result.get("error"))
    return result


@router.get("/arm64/vm/{task_id}/status")
async def arm64_vm_status(task_id: str):
    """查询 ARM64 VM 状态"""
    from app.fuzz.arm64 import arm64_manager
    return arm64_manager.get_vm_status(task_id)


@router.get("/arm64/status")
async def arm64_status():
    """检查 ARM64 支持状态"""
    from app.fuzz.arm64 import arm64_manager
    return arm64_manager.get_system_info()


# ===== 综合状态 =====

@router.get("/status")
async def phase3_status():
    """Phase 3 组件状态总览"""
    from app.analysis.angr_bridge import angr_bridge
    from app.analysis.ghidra import ghidra_headless
    from app.fuzz.intel_pt import intel_pt_manager
    from app.fuzz.arm64 import arm64_manager

    return {
        "angr": {
            "available": angr_bridge.is_available(),
            "version": angr_bridge.get_version(),
        },
        "ghidra": {
            "available": ghidra_headless.is_available(),
            "version": ghidra_headless.get_version(),
        },
        "intel_pt": intel_pt_manager.get_cpu_info(),
        "arm64": arm64_manager.get_system_info(),
    }
