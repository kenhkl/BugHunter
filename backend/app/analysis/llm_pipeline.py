"""LLM 分析管线 - 协调崩溃分析全流程"""
import json
from openai import OpenAI
from app.core.config import get_settings
from app.crash.triage import llm_triage
from app.analysis.root_cause import root_cause_analyzer
from app.analysis.exploit_eval import exploit_evaluator

settings = get_settings()


def _get_rag_context(crash: dict) -> str:
    """获取 RAG 检索上下文（延迟导入避免循环依赖）"""
    try:
        from app.analysis.rag import rag_retriever
        return rag_retriever.get_context_for_crash(crash)
    except Exception:
        return ""


def _get_ghidra_context(crash: dict) -> str:
    """获取 Ghidra 反编译上下文（Phase 3）"""
    try:
        from app.analysis.ghidra import ghidra_headless
        binary_path = crash.get("binary_path", "")
        if binary_path and ghidra_headless.is_available():
            result = ghidra_headless.decompile_for_crash(binary_path, crash.get("crash_address", ""))
            if result.get("success"):
                return ghidra_headless.get_decompiled_context(result.get("task_id", ""))
    except Exception:
        pass
    return ""


class LLMAnalysisPipeline:
    """AI 分析管线：分类 → 根因 → 评分 → 修复建议"""

    def __init__(self):
        self.client = OpenAI(api_key=settings.openai_api_key) if settings.openai_api_key else None

    async def analyze_crash(self, crash: dict, similar_cves: list[str] = None) -> dict:
        """对单个崩溃执行完整 AI 分析管线"""
        result = {
            "crash_id": crash.get("crash_id", ""),
            "pipeline_version": "3.0",
        }

        # Stage 1: 启发式预过滤
        should_llm, heuristic_reason = llm_triage.heuristic_filter(crash)
        result["heuristic"] = {"result": heuristic_reason, "should_llm": should_llm}

        if not should_llm:
            result["classification"] = "false_positive"
            result["exploitability_score"] = 0.0
            result["skip_reason"] = heuristic_reason
            return result

        # Stage 1.5: RAG 检索相似漏洞上下文
        rag_context = _get_rag_context(crash)
        if rag_context and not similar_cves:
            similar_cves = [rag_context]

        # Stage 1.6: Ghidra 反编译上下文 (Phase 3)
        ghidra_context = _get_ghidra_context(crash)
        if ghidra_context:
            result["ghidra_decompiled"] = True

        # Stage 2: LLM 分类
        triage_result = llm_triage.classify(crash, similar_cves)
        result.update({
            "classification": triage_result["classification"],
            "exploitability_score": triage_result["exploitability_score"],
            "vulnerability_type": triage_result["vulnerability_type"],
            "exploitation_primitives": triage_result.get("exploitation_primitives", []),
            "llm_confidence": triage_result["confidence"],
        })

        # Stage 3: 根因分析（仅对真实漏洞）
        if triage_result["classification"] == "real_vuln" or triage_result["exploitability_score"] >= 5:
            root_cause = await root_cause_analyzer.analyze(crash, similar_cves or [])
            result["root_cause"] = root_cause

        # Stage 4: 可利用性深度评估
        exploit_eval = await exploit_evaluator.evaluate(crash, triage_result)
        result["exploitability_details"] = exploit_eval

        # Stage 5: 修复建议生成
        if triage_result["classification"] in ("real_vuln", "uncertain"):
            result["fix_suggestion"] = await self._generate_fix_suggestion(
                crash, triage_result
            )

        # Stage 6: PoC 自动生成 (Phase 3, 仅对高可利用性漏洞)
        if triage_result.get("exploitability_score", 0) >= 7:
            try:
                from app.analysis.poc_generator import poc_generator
                poc_result = poc_generator.generate(crash, result)
                result["poc"] = {
                    "poc_id": poc_result.poc_id,
                    "code": poc_result.code[:2000],
                    "confidence": poc_result.confidence,
                    "type": poc_result.poc_type.value,
                }
            except Exception:
                pass

        return result

    async def _generate_fix_suggestion(self, crash: dict, triage: dict) -> str:
        """生成修复建议"""
        if not self.client:
            return "Manual review recommended."

        crash_type = crash.get("crash_type", "unknown")
        vuln_type = triage.get("vulnerability_type", crash_type)

        prompt = f"""As a Linux kernel security expert, provide concise fix suggestions for:
Vulnerability Type: {vuln_type}
Crash Type: {crash_type}

Provide:
1. Immediate mitigation (workaround)
2. Code-level fix approach (what function/file to modify)
3. Reference similar patches if known

Keep response under 200 words."""
        response = self.client.chat.completions.create(
            model=settings.openai_model,
            messages=[{"role": "user", "content": prompt}],
            temperature=0.3,
            max_tokens=512,
        )
        return response.choices[0].message.content

    async def batch_analyze(self, crashes: list[dict], max_concurrent: int = 5) -> list[dict]:
        """批量分析（限流 + 并发控制）"""
        import asyncio

        semaphore = asyncio.Semaphore(max_concurrent)

        async def limited_analyze(crash):
            async with semaphore:
                return await self.analyze_crash(crash)

        tasks = [limited_analyze(c) for c in crashes]
        return await asyncio.gather(*tasks)


llm_pipeline = LLMAnalysisPipeline()
