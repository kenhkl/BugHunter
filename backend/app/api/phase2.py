"""Phase 2 API 端点

提供 AFL++、DynamoRIO、差分测试、RAG 知识库的 REST API。
"""
from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field
from typing import Optional

router = APIRouter(prefix="/api/phase2", tags=["phase2"])


# ===== AFL++ =====

class AFLppStartRequest(BaseModel):
    target_binary: str
    input_dir: str = "/tmp/afl-input"
    output_dir: str = "/tmp/afl-output"
    args: list[str] = []
    timeout: int = Field(default=5000, ge=100, le=60000)
    memory_limit: int = Field(default=256, ge=16, le=4096)
    dictionary: str = ""
    use_qemu: bool = False
    parallel_count: int = Field(default=1, ge=1, le=8)


@router.post("/afl/start")
async def afl_start(req: AFLppStartRequest):
    """启动 AFL++ Fuzz 任务"""
    from app.fuzz.aflpp import aflpp_manager, AFLppConfig
    import uuid

    task_id = str(uuid.uuid4())[:8]
    config = AFLppConfig(
        target_binary=req.target_binary,
        input_dir=req.input_dir,
        output_dir=req.output_dir,
        args=req.args,
        timeout=req.timeout,
        memory_limit=req.memory_limit,
        dictionary=req.dictionary,
        use_qemu=req.use_qemu,
        parallel_count=req.parallel_count,
    )
    result = aflpp_manager.start(task_id, config)
    if not result.get("success"):
        raise HTTPException(status_code=400, detail=result.get("error"))
    return result


@router.post("/afl/{task_id}/stop")
async def afl_stop(task_id: str):
    """停止 AFL++ 任务"""
    from app.fuzz.aflpp import aflpp_manager
    result = aflpp_manager.stop(task_id)
    if not result.get("success"):
        raise HTTPException(status_code=404, detail=result.get("error"))
    return result


@router.get("/afl/{task_id}/status")
async def afl_status(task_id: str):
    """查询 AFL++ 状态"""
    from app.fuzz.aflpp import aflpp_manager
    return aflpp_manager.get_status(task_id)


@router.get("/afl/{task_id}/crashes")
async def afl_crashes(task_id: str):
    """获取 AFL++ 发现的 crashes"""
    from app.fuzz.aflpp import aflpp_manager
    return {"crashes": aflpp_manager.get_crashes(task_id)}


@router.get("/afl/{task_id}/coverage")
async def afl_coverage(task_id: str):
    """获取 AFL++ 覆盖率统计"""
    from app.fuzz.aflpp import aflpp_manager
    return aflpp_manager.get_coverage_stats(task_id)


# ===== DynamoRIO =====

class DynamoRIOStartRequest(BaseModel):
    target_binary: str
    args: list[str] = []
    output_dir: str = "/tmp/drcov-output"
    arch: str = "x86_64"
    coverage: bool = True
    timeout: int = Field(default=5000, ge=100, le=60000)


@router.post("/dynamorio/start")
async def dynamorio_start(req: DynamoRIOStartRequest):
    """启动 DynamoRIO 插桩运行"""
    from app.fuzz.dynamorio import dynamorio_manager, DynamoRIOConfig
    import uuid

    task_id = str(uuid.uuid4())[:8]
    config = DynamoRIOConfig(
        target_binary=req.target_binary,
        args=req.args,
        output_dir=req.output_dir,
        arch=req.arch,
        coverage=req.coverage,
        timeout=req.timeout,
    )
    result = dynamorio_manager.start(task_id, config)
    if not result.get("success"):
        raise HTTPException(status_code=400, detail=result.get("error"))
    return result


@router.post("/dynamorio/{task_id}/stop")
async def dynamorio_stop(task_id: str):
    """停止 DynamoRIO 运行"""
    from app.fuzz.dynamorio import dynamorio_manager
    result = dynamorio_manager.stop(task_id)
    if not result.get("success"):
        raise HTTPException(status_code=404, detail=result.get("error"))
    return result


@router.get("/dynamorio/{task_id}/status")
async def dynamorio_status(task_id: str):
    """查询 DynamoRIO 状态"""
    from app.fuzz.dynamorio import dynamorio_manager
    return dynamorio_manager.get_status(task_id)


@router.get("/dynamorio/status")
async def dynamorio_available():
    """检查 DynamoRIO 是否可用"""
    from app.fuzz.dynamorio import dynamorio_manager
    return {
        "available": dynamorio_manager.is_available(),
        "version": dynamorio_manager.get_version(),
    }


# ===== 差分测试 =====

class DiffTargetRequest(BaseModel):
    name: str
    binary_path: str
    vm_id: str = ""
    kernel_version: str = ""


class DiffTestRequest(BaseModel):
    target_a: DiffTargetRequest
    target_b: DiffTargetRequest
    syscalls: list[str] = Field(default=["read", "write", "open", "close", "ioctl"],
                                min_length=1, max_length=50)
    suite_name: str = "default"


@router.post("/diff-test/run")
async def diff_test_run(req: DiffTestRequest):
    """执行差分测试"""
    from app.fuzz.diff_test import diff_tester, DiffTarget, TestCase

    target_a = DiffTarget(
        name=req.target_a.name,
        binary_path=req.target_a.binary_path,
        vm_id=req.target_a.vm_id,
        kernel_version=req.target_a.kernel_version,
    )
    target_b = DiffTarget(
        name=req.target_b.name,
        binary_path=req.target_b.binary_path,
        vm_id=req.target_b.vm_id,
        kernel_version=req.target_b.kernel_version,
    )

    # 生成测试用例
    cases = diff_tester.generate_syscall_tests(req.syscalls)
    diff_tester.add_test_cases(req.suite_name, cases)

    result = diff_tester.run_batch(target_a, target_b, req.suite_name)
    if not result.get("success"):
        raise HTTPException(status_code=400, detail=result.get("error"))
    return result


@router.get("/diff-test/results")
async def diff_test_results(severity: str = None):
    """获取差分测试结果"""
    from app.fuzz.diff_test import diff_tester, DiffSeverity

    sev = None
    if severity:
        try:
            sev = DiffSeverity(severity)
        except ValueError:
            raise HTTPException(400, f"Invalid severity: {severity}")

    return {"results": diff_tester.get_results(sev)}


@router.post("/diff-test/clear")
async def diff_test_clear():
    """清空差分测试结果"""
    from app.fuzz.diff_test import diff_tester
    diff_tester.clear_results()
    return {"status": "cleared"}


# ===== RAG 知识库 =====

class RAGSearchRequest(BaseModel):
    query: str = Field(min_length=2, max_length=1000)
    top_k: int = Field(default=5, ge=1, le=20)
    severity: str = None
    min_cvss: float = None


class RAGInsertRequest(BaseModel):
    cve_id: str
    title: str
    description: str
    severity: str = ""
    cvss_score: float = 0.0
    cwe_ids: list[str] = []


@router.post("/rag/search")
async def rag_search(req: RAGSearchRequest):
    """语义检索相似 CVE"""
    from app.analysis.rag import rag_retriever

    filters = {}
    if req.severity:
        filters["severity"] = req.severity
    if req.min_cvss is not None:
        filters["min_cvss"] = req.min_cvss

    results = rag_retriever.search(req.query, top_k=req.top_k, filters=filters)
    return {"query": req.query, "results": results}


@router.post("/rag/insert")
async def rag_insert(req: RAGInsertRequest):
    """插入 CVE 文档到知识库"""
    from app.analysis.rag import rag_retriever, CVEDocument

    doc = CVEDocument(
        cve_id=req.cve_id,
        title=req.title,
        description=req.description,
        severity=req.severity,
        cvss_score=req.cvss_score,
        cwe_ids=req.cwe_ids,
    )
    result = rag_retriever.insert_documents([doc])
    return result


@router.get("/rag/stats")
async def rag_stats():
    """获取知识库统计"""
    from app.analysis.rag import rag_retriever
    return rag_retriever.get_collection_stats()


@router.post("/rag/init-collection")
async def rag_init_collection():
    """初始化 Milvus 集合"""
    from app.analysis.rag import rag_retriever
    success = rag_retriever.create_collection()
    return {"success": success}


# ===== CVE 数据管线 =====

class CVECollectRequest(BaseModel):
    max_cves: int = Field(default=500, ge=10, le=5000)
    enrich_exploits: bool = True


@router.post("/cve/collect")
async def cve_collect(req: CVECollectRequest):
    """运行 CVE 数据采集管线"""
    from app.analysis.cve_crawler import cve_pipeline

    result = cve_pipeline.run_full_pipeline(max_cves=req.max_cves)
    if not result.get("success"):
        raise HTTPException(status_code=500, detail="CVE collection failed")
    return result


@router.get("/cve/search")
async def cve_search(keyword: str = Query(..., min_length=2), limit: int = Query(20, le=100)):
    """搜索 CVE"""
    from app.analysis.cve_crawler import NVDClient

    client = NVDClient()
    records = client.fetch_cves_by_keyword(keyword, max_results=limit)
    return {
        "keyword": keyword,
        "count": len(records),
        "results": [
            {
                "cve_id": r.cve_id,
                "title": r.title,
                "severity": r.severity,
                "cvss_score": r.cvss_v3_score,
                "published": r.published_date,
            }
            for r in records
        ],
    }


# ===== 综合状态 =====

@router.get("/status")
async def phase2_status():
    """Phase 2 组件状态总览"""
    from app.fuzz.aflpp import aflpp_manager
    from app.fuzz.dynamorio import dynamorio_manager
    from app.analysis.rag import rag_retriever

    return {
        "aflpp": {
            "available": aflpp_manager.is_available(),
            "version": aflpp_manager.get_version(),
        },
        "dynamorio": {
            "available": dynamorio_manager.is_available(),
            "version": dynamorio_manager.get_version(),
        },
        "rag": rag_retriever.get_collection_stats(),
    }
