"""攻击假设 API - 将白/灰盒分析产出转为可验证 hypotheses"""
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

router = APIRouter(prefix="/api/hypotheses", tags=["hypotheses"])


class HypothesisGenerateRequest(BaseModel):
    crash: dict = Field(default_factory=dict, description="崩溃上下文（crash_type/stack_trace 等）")
    use_rag: bool = True
    rag_top_k: int = Field(default=5, ge=1, le=20)
    cves: list[dict] = Field(default_factory=list)
    patches: list[dict] = Field(default_factory=list)
    ghidra_analysis: dict | None = None
    ghidra_task_id: str | None = None
    angr_result: dict | None = None
    angr_task_id: str | None = None


@router.post("/generate")
async def generate_hypotheses(req: HypothesisGenerateRequest):
    """聚合 RAG/CVE/patch/Ghidra/angr 产出生成标准化攻击假设"""
    from app.analysis.hypotheses import hypothesis_builder

    ghidra = req.ghidra_analysis
    if ghidra is None and req.ghidra_task_id:
        from app.analysis.ghidra import ghidra_headless
        ghidra = ghidra_headless.analyze_with_llm(req.ghidra_task_id, req.crash or None)
        if not ghidra or not ghidra.get("success"):
            raise HTTPException(
                status_code=404,
                detail=(ghidra or {}).get("error", "ghidra analysis not found"),
            )

    angr = req.angr_result
    if angr is None and req.angr_task_id:
        from app.analysis.angr_bridge import angr_bridge
        angr = angr_bridge.get_result(req.angr_task_id)
        if not angr or not angr.get("success"):
            raise HTTPException(
                status_code=404,
                detail=(angr or {}).get("error", "angr result not found"),
            )

    hypotheses = hypothesis_builder.build(
        req.crash or None,
        use_rag=req.use_rag,
        rag_top_k=req.rag_top_k,
        cves=req.cves,
        patches=req.patches,
        ghidra=ghidra,
        angr=angr,
    )
    return {"count": len(hypotheses), "hypotheses": hypotheses}
