"""LLM 崩溃分类器 - 可利用性判定"""
import json
from openai import OpenAI
from app.core.config import get_settings
from app.crash.evidence import crash_evidence_gate

settings = get_settings()


class LLMTriage:
    """基于 LLM 的崩溃分类器

    策略：先经启发式规则预过滤，仅 Top-N 可疑崩溃送入 LLM，
    避免 Token 成本爆炸。
    """

    def __init__(self):
        if settings.openai_api_key:
            kwargs = {"api_key": settings.openai_api_key}
            if settings.openai_base_url:
                kwargs["base_url"] = settings.openai_base_url
            self.client = OpenAI(**kwargs)
        else:
            self.client = None

    # ---- Heuristic Pre-filter ----
    def heuristic_filter(self, crash: dict) -> tuple[bool, str]:
        """启发式预过滤：快速排除明显误报"""
        crash_type = crash.get("crash_type", "").lower()

        # 直接排除的模式
        exclude_patterns = [
            "kernel_warning",
            "assertion_failure",
            "stack_corruption",
        ]
        for pat in exclude_patterns:
            if pat in crash_type:
                return False, "heuristic_exclude"

        # 高优先级进入 LLM 的模式
        priority_patterns = [
            "memory_corruption",
            "use-after-free",
            "out-of-bounds",
            "double-free",
            "null_deref",
            "kernel_panic",
            "general_protection",
        ]
        for pat in priority_patterns:
            if pat in crash_type:
                return True, "heuristic_high_priority"

        # 默认低优先级但送入 LLM
        return True, "heuristic_medium"

    # ---- LLM Classification ----
    def classify(self, crash: dict, similar_cves: list[str] = None) -> dict:
        """LLM 分类器：判断崩溃是否可被利用，并叠加证据门禁"""
        result = self._classify_raw(crash, similar_cves)
        return self._apply_evidence_gate(crash, result)

    def _classify_raw(self, crash: dict, similar_cves: list[str] = None) -> dict:
        """原始分类逻辑（未做证据门禁）"""
        if not self.client:
            return self._fallback_classify(crash)

        crash_summary = self._build_crash_summary(crash)

        context = ""
        if similar_cves:
            context = "\nSimilar historical vulnerabilities:\n"
            for cve in similar_cves[:3]:
                context += f"- {cve}\n"

        prompt = f"""You are a Linux kernel vulnerability triage expert. Analyze this crash and determine:
1. Is this likely exploitable?
2. What is the exploitation potential (0-10)?
3. What is the likely vulnerability type?
4. What exploitation primitives might be available?

{context}
Crash Information:
{crash_summary}

Respond in JSON format:
{{
  "classification": "real_vuln" | "false_positive" | "uncertain",
  "exploitability_score": 0-10,
  "vulnerability_type": "UAF/OOB/race/null-deref/...",
  "exploitation_primitives": ["..."],
  "confidence": 0-100,
  "reasoning": "brief explanation"
}}
"""
        try:
            response = self.client.chat.completions.create(
                model=settings.openai_model,
                messages=[{"role": "user", "content": prompt}],
                temperature=0.2,
                max_tokens=1024,
            )
            content = response.choices[0].message.content or ""
            # 处理 LLM 返回 markdown 代码块包裹的 JSON
            if "```" in content:
                import re
                match = re.search(r"```(?:json)?\s*\n?(.*?)\n?\s*```", content, re.DOTALL)
                if match:
                    content = match.group(1).strip()
            result = json.loads(content)
            return {
                "classification": result.get("classification", "uncertain"),
                "exploitability_score": float(result.get("exploitability_score", 0)),
                "vulnerability_type": result.get("vulnerability_type", "unknown"),
                "exploitation_primitives": result.get("exploitation_primitives", []),
                "confidence": int(result.get("confidence", 50)),
                "reasoning": result.get("reasoning", ""),
            }
        except (json.JSONDecodeError, KeyError):
            return self._fallback_classify(crash)
        except Exception:
            return self._fallback_classify(crash)

    def _apply_evidence_gate(self, crash: dict, result: dict) -> dict:
        """证据不足时降级分类结果，避免未验证崩溃进入报告流程"""
        gate = crash_evidence_gate.evaluate(crash)
        result["evidence_gate"] = gate
        if gate["passed"]:
            return result

        if result.get("classification") == "real_vuln":
            result["classification"] = "uncertain"
        result["exploitability_score"] = min(
            float(result.get("exploitability_score", 0)), 5.0
        )
        result["confidence"] = min(int(result.get("confidence", 0)), 40)
        reasoning = result.get("reasoning", "")
        result["reasoning"] = (
            f"{reasoning} | 证据门禁未通过: {gate['reason']}".strip(" |")
        )
        return result

    def _build_crash_summary(self, crash: dict) -> str:
        """构建 LLM 可理解的崩溃摘要"""
        parts = []
        parts.append(f"Crash Type: {crash.get('crash_type', 'unknown')}")
        parts.append(f"Crash Address: {crash.get('crash_address', 'N/A')}")

        # 栈回溯（取前 5 层）
        stack = crash.get("stack_trace", [])
        if stack:
            parts.append("Stack Trace:")
            for i, frame in enumerate(stack[:5]):
                parts.append(
                    f"  #{i} {frame.get('module', '?')}:"
                    f"{frame.get('symbol', '?')}+{frame.get('offset', '?')}"
                )

        # 关键寄存器
        regs = crash.get("registers", {})
        key_regs = {k: v for k, v in regs.items()
                    if k.upper() in ("RIP", "RSP", "CR2")}
        if key_regs:
            parts.append(f"Key Registers: {json.dumps(key_regs)}")

        return "\n".join(parts)

    def _fallback_classify(self, crash: dict) -> dict:
        """无 LLM 时的回退分类（基于启发式规则）"""
        crash_type = crash.get("crash_type", "").lower()
        memory_types = ["memory_corruption", "use-after-free", "out-of-bounds", "double-free"]

        if any(t in crash_type for t in memory_types):
            return {
                "classification": "real_vuln",
                "exploitability_score": 7.0,
                "vulnerability_type": crash_type,
                "exploitation_primitives": ["memory_corruption"],
                "confidence": 60,
                "reasoning": "Heuristic: memory corruption crash type",
            }

        panic_types = ["kernel_panic", "general_protection", "null_deref"]
        if any(t in crash_type for t in panic_types):
            return {
                "classification": "real_vuln",
                "exploitability_score": 5.0,
                "vulnerability_type": crash_type,
                "exploitation_primitives": ["kernel_panic"],
                "confidence": 50,
                "reasoning": "Heuristic: kernel panic / GP fault",
            }

        return {
            "classification": "uncertain",
            "exploitability_score": 3.0,
            "vulnerability_type": "unknown",
            "exploitation_primitives": [],
            "confidence": 20,
            "reasoning": "Heuristic: insufficient info, needs manual review",
        }


llm_triage = LLMTriage()
