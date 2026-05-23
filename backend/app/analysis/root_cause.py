"""根因推导"""
import json
from openai import OpenAI
from app.core.config import get_settings

settings = get_settings()


class RootCauseAnalyzer:
    """基于 LLM + RAG (Phase 2) 的根因分析"""

    def __init__(self):
        self.client = OpenAI(api_key=settings.openai_api_key) if settings.openai_api_key else None

    async def analyze(self, crash: dict, similar_cves: list[str]) -> dict:
        """推导崩溃根因"""
        if not self.client:
            return self._fallback_root_cause(crash)

        crash_summary = self._build_crash_summary(crash)
        cve_context = ""
        if similar_cves:
            cve_context = "\nSimilar CVEs:\n" + "\n".join(f"- {c}" for c in similar_cves[:5])

        prompt = f"""You are a Linux kernel root cause analysis expert. Based on the crash information,
perform a detailed root cause analysis covering:

1. Which kernel subsystem is affected?
2. What is the likely bug pattern (e.g., race condition, missing bounds check, refcount leak)?
3. What code path leads to the crash?
4. Is this a new vulnerability or a known pattern?

{cve_context}
Crash:
{crash_summary}

Respond in JSON:
{{
  "subsystem": "mm/net/fs/drivers/...",
  "bug_pattern": "race/missing-check/int-overflow/...",
  "code_path": "description of the vulnerable code path",
  "is_known_pattern": true/false,
  "confidence": 0-100,
  "detailed_analysis": "2-3 sentence analysis",
  "related_functions": ["function_names"]
}}
"""
        response = self.client.chat.completions.create(
            model=settings.openai_model,
            messages=[{"role": "user", "content": prompt}],
            temperature=0.2,
            max_tokens=1024,
        )

        try:
            return json.loads(response.choices[0].message.content)
        except (json.JSONDecodeError, KeyError):
            return self._fallback_root_cause(crash)

    def _build_crash_summary(self, crash: dict) -> str:
        parts = []
        parts.append(f"Type: {crash.get('crash_type', 'unknown')}")
        parts.append(f"Address: {crash.get('crash_address', 'N/A')}")

        stack = crash.get("stack_trace", [])
        if stack:
            parts.append("Stack:")
            for i, f in enumerate(stack[:8]):
                parts.append(f"  #{i} {f.get('symbol', '?')} [{f.get('module', '?')}+{f.get('offset', '?')}]")

        regs = crash.get("registers", {})
        if regs:
            parts.append(f"Registers: {json.dumps(regs)}")

        return "\n".join(parts)

    def _fallback_root_cause(self, crash: dict) -> dict:
        stack = crash.get("stack_trace", [])
        module = stack[0].get("module", "unknown") if stack else "unknown"

        return {
            "subsystem": module,
            "bug_pattern": crash.get("crash_type", "unknown"),
            "code_path": "Requires manual analysis",
            "is_known_pattern": False,
            "confidence": 30,
            "detailed_analysis": "LLM not available; heuristic: crash in " + module,
            "related_functions": [f.get("symbol", "") for f in stack[:3] if f.get("symbol")],
        }


root_cause_analyzer = RootCauseAnalyzer()
