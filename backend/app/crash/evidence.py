"""崩溃证据门禁 - 只有具备可复核证据的崩溃才进入漏洞报告流程"""
from __future__ import annotations

from typing import Any


class CrashEvidenceGate:
    """评估崩溃是否具备提交/报告所需的最小证据集。

    证据要素:
      - crash_type: 明确的崩溃类型（非 unknown）
      - stack_trace 或 raw_log/raw_snippet: 可定位的崩溃现场
      - reproducer: PoC / 产物 / 已复现次数
      - vm_id: 来源 VM 标识
    """

    def evaluate(self, crash: dict[str, Any]) -> dict[str, Any]:
        crash = crash or {}
        evidence = crash.get("evidence")
        if not isinstance(evidence, dict):
            evidence = {}

        missing: list[str] = []

        crash_type = str(crash.get("crash_type") or "").strip()
        if not crash_type or crash_type.lower() == "unknown":
            missing.append("crash_type")

        stack = crash.get("stack_trace") or evidence.get("stack_trace")
        raw_log = (
            crash.get("raw_log")
            or crash.get("raw_snippet")
            or evidence.get("raw_log")
            or evidence.get("raw_snippet")
        )
        if not stack and not raw_log:
            missing.append("stack_trace_or_raw_log")

        reproduced_count = int(evidence.get("reproduced_count", 0) or 0)
        has_reproducer = bool(
            crash.get("poc_code")
            or crash.get("artifact_url")
            or evidence.get("reproducer")
            or evidence.get("poc_code")
            or evidence.get("artifact_url")
            or reproduced_count > 0
        )
        if not has_reproducer:
            missing.append("reproducer")

        vm_id = crash.get("vm_id") or evidence.get("vm_id")
        if not vm_id:
            missing.append("vm_id")

        passed = not missing
        if passed and reproduced_count > 0:
            status = "reproduced"
        elif passed:
            status = "verified"
        else:
            status = "missing"

        reason = "证据齐全" if passed else f"缺少证据: {', '.join(missing)}"
        return {
            "passed": passed,
            "status": status,
            "missing": missing,
            "reason": reason,
        }


crash_evidence_gate = CrashEvidenceGate()
