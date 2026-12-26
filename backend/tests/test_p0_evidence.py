"""P0 测试：扫描模式、白/灰盒假设与崩溃证据门禁"""
import pytest
from pydantic import ValidationError


def _complete_crash() -> dict:
    return {
        "crash_type": "use-after-free",
        "crash_address": "0xffff888000000000",
        "stack_trace": [
            {"module": "vmlinux", "symbol": "do_sys_open", "offset": "0x123"}
        ],
        "registers": {"RIP": "0xffffffff81234567"},
        "vm_id": "vm-1",
        "raw_log": "KASAN: use-after-free in do_sys_open",
        "poc_code": "int main(void) { return 0; }",
    }


class TestCrashEvidenceGate:
    """崩溃证据门禁"""

    def test_missing_evidence_detected(self):
        from app.crash.evidence import crash_evidence_gate

        result = crash_evidence_gate.evaluate({
            "crash_type": "unknown",
            "stack_trace": [],
            "registers": {},
        })
        assert result["passed"] is False
        assert result["status"] == "missing"
        assert set(result["missing"]) >= {
            "crash_type",
            "stack_trace_or_raw_log",
            "reproducer",
            "vm_id",
        }
        assert "缺少证据" in result["reason"]

    def test_complete_evidence_passes(self):
        from app.crash.evidence import crash_evidence_gate

        result = crash_evidence_gate.evaluate(_complete_crash())
        assert result["passed"] is True
        assert result["status"] == "verified"
        assert result["missing"] == []

    def test_reproduced_status(self):
        from app.crash.evidence import crash_evidence_gate

        crash = _complete_crash()
        crash["evidence"] = {"reproduced_count": 3}
        result = crash_evidence_gate.evaluate(crash)
        assert result["passed"] is True
        assert result["status"] == "reproduced"

    def test_raw_log_with_artifact_is_enough(self):
        from app.crash.evidence import crash_evidence_gate

        crash = {
            "crash_type": "kernel_panic",
            "evidence": {"raw_log": "Kernel panic - not syncing"},
            "artifact_url": "s3://bughunter/crash-1/repro",
            "vm_id": "vm-2",
        }
        result = crash_evidence_gate.evaluate(crash)
        assert result["passed"] is True
        assert result["status"] == "verified"


class TestEvidenceAwareTriage:
    """证据门禁接入 LLM 分类器"""

    def test_fallback_classify_unchanged(self):
        from app.crash.triage import llm_triage

        result = llm_triage._fallback_classify({"crash_type": "memory_corruption"})
        assert result["classification"] == "real_vuln"
        assert result["exploitability_score"] == 7.0

    def test_classify_downgrades_without_evidence(self):
        from app.crash.triage import llm_triage

        result = llm_triage.classify({"crash_type": "memory_corruption"})
        assert result["classification"] == "uncertain"
        assert result["exploitability_score"] <= 5.0
        assert result["confidence"] <= 40
        assert result["evidence_gate"]["passed"] is False
        assert "证据门禁未通过" in result["reasoning"]

    def test_classify_keeps_real_vuln_with_evidence(self):
        from app.crash.triage import llm_triage

        result = llm_triage.classify(_complete_crash())
        assert result["classification"] == "real_vuln"
        assert result["exploitability_score"] == 7.0
        assert result["evidence_gate"]["passed"] is True


class TestTaskModeSchemas:
    """白/灰/黑盒模式与假设输入校验"""

    def test_blackbox_default(self):
        from app.schemas.task import TaskCreate, ScanModeEnum

        req = TaskCreate(target_os="linux_6.1")
        assert req.mode == ScanModeEnum.BLACKBOX
        assert req.hypotheses == []

    def test_graybox_requires_hypotheses(self):
        from app.schemas.task import TaskCreate

        with pytest.raises(ValidationError):
            TaskCreate(target_os="linux_6.1", mode="graybox")

    def test_whitebox_requires_hypotheses(self):
        from app.schemas.task import TaskCreate

        with pytest.raises(ValidationError):
            TaskCreate(target_os="linux_6.1", mode="whitebox")

    def test_whitebox_with_hypotheses(self):
        from app.schemas.task import TaskCreate, ScanModeEnum

        req = TaskCreate(
            target_os="linux_6.1",
            mode="whitebox",
            hypotheses=[{
                "id": "h1",
                "cve": "CVE-2024-0001",
                "source": "patch_diff",
                "target": "drivers/net",
            }],
        )
        assert req.mode == ScanModeEnum.WHITEBOX
        assert req.hypotheses[0]["cve"] == "CVE-2024-0001"


class TestManualConfirmEvidenceGate:
    """人工确认接口的证据门禁"""

    def _db_with(self, crash):
        class _Result:
            def scalar_one_or_none(self):
                return crash

        class _DB:
            async def execute(self, _query):
                return _Result()

            async def flush(self):
                return None

            async def refresh(self, _obj):
                return None

        return _DB()

    @pytest.mark.asyncio
    async def test_real_vuln_without_evidence_rejected(self):
        from fastapi import HTTPException
        from app.api.crashes import classify_crash
        from app.models.crash import Crash
        from app.schemas.crash import CrashConfirmRequest, CrashClassification

        crash = Crash(
            id="c1",
            task_id="t1",
            vm_id="vm-1",
            target_os="linux_6.1",
            crash_type="memory_corruption",
            stack_trace=[],
            registers={},
            stack_hash="h1",
            evidence={},
        )
        req = CrashConfirmRequest(
            crash_id="c1",
            classification=CrashClassification.REAL_VULN,
        )
        with pytest.raises(HTTPException) as exc:
            await classify_crash(req, db=self._db_with(crash))
        assert exc.value.status_code == 400
        assert "证据不足" in exc.value.detail

    @pytest.mark.asyncio
    async def test_real_vuln_with_evidence_accepted(self):
        from app.api.crashes import classify_crash
        from app.models.crash import Crash
        from app.schemas.crash import CrashConfirmRequest, CrashClassification

        crash = Crash(
            id="c2",
            task_id="t1",
            vm_id="vm-1",
            target_os="linux_6.1",
            crash_type="memory_corruption",
            stack_trace=[],
            registers={},
            stack_hash="h2",
            evidence={},
        )
        req = CrashConfirmRequest(
            crash_id="c2",
            classification=CrashClassification.REAL_VULN,
            evidence={"raw_log": "KASAN: use-after-free", "reproducer": "poc.c"},
        )
        result = await classify_crash(req, db=self._db_with(crash))
        assert result.is_real_vuln is True
        assert result.evidence_status == "verified"
        assert result.evidence["raw_log"] == "KASAN: use-after-free"


class TestCrashSchemaEvidence:
    """崩溃 schema 证据字段"""

    def test_confirm_request_accepts_evidence(self):
        from app.schemas.crash import CrashConfirmRequest

        req = CrashConfirmRequest(
            crash_id="c1",
            classification="real_vuln",
            evidence={"raw_log": "KASAN: use-after-free"},
        )
        assert req.evidence["raw_log"] == "KASAN: use-after-free"
