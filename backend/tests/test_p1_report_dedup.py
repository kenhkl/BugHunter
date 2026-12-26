"""P1-2 测试：崩溃去重与报告导出"""
import json

import pytest


class TestCrashDedup:
    def test_compute_stack_hash(self):
        from app.crash.dedup import compute_stack_hash

        stack = [
            {"module": "vmlinux", "symbol": "do_sys_open"},
            {"module": "vmlinux", "symbol": "__x64_sys_openat"},
        ]
        h1 = compute_stack_hash(stack)
        h2 = compute_stack_hash(stack)
        assert h1 == h2
        assert len(h1) == 16
        assert compute_stack_hash([], "fallback-id") == "fallback-id"
        assert compute_stack_hash([], "") == ""

    def test_find_duplicate_sync(self):
        from sqlalchemy import create_engine
        from sqlalchemy.orm import Session
        from app.core.database import Base
        from app.models.crash import Crash
        from app.models.report import Report  # noqa: F401
        from app.models.task import Task  # noqa: F401
        from app.crash.dedup import find_duplicate_sync

        engine = create_engine("sqlite://")
        Base.metadata.create_all(engine)
        try:
            with Session(engine) as db:
                db.add(Crash(
                    id="c-1",
                    task_id="t-1",
                    vm_id="vm-1",
                    target_os="linux_6.1",
                    stack_hash="hash-1",
                ))
                db.flush()

                dup = find_duplicate_sync(db, Crash, "t-1", "hash-1")
                assert dup is not None and dup.id == "c-1"
                assert find_duplicate_sync(db, Crash, "t-1", "hash-1", exclude_id="c-1") is None
                assert find_duplicate_sync(db, Crash, "t-2", "hash-1") is None
                assert find_duplicate_sync(db, Crash, "t-1", "") is None
        finally:
            engine.dispose()


class TestReportExporter:
    def _report(self):
        from app.models.report import Report

        return Report(
            id="report-1",
            crash_id="crash-1",
            task_id="task-1",
            title="[EXT4] UAF 漏洞",
            vuln_summary="## 漏洞摘要\nuse-after-free",
            reproduce_steps="## 复现步骤\nrun poc",
            root_cause="race in ext4_file_open",
            fix_suggestion="add lock",
            exploitability_score=8.5,
            status="confirmed",
            confirmed_by="human",
        )

    def _crash(self):
        return {
            "crash_type": "use-after-free",
            "target_os": "linux_6.1",
            "vm_id": "vm-1",
            "stack_trace": [{"module": "vmlinux", "symbol": "ext4_file_open", "offset": "0x1"}],
            "evidence": {
                "raw_log": "KASAN: use-after-free in ext4_file_open",
                "matched_hypotheses": [{
                    "hypothesis_id": "h-uaf-1",
                    "score": 0.9,
                    "reasons": ["target:ext4_file_open"],
                }],
            },
            "evidence_status": "verified",
            "evidence_gate_reason": "证据齐全",
            "poc_code": "int main(void) { return 0; }",
            "artifact_url": "s3://bughunter/crash-1/repro",
            "duplicate_of": None,
        }

    def test_render_markdown(self):
        from app.report.exporter import report_exporter

        fmt, content, ext = report_exporter.render(
            self._report(), "markdown", self._crash()
        )
        assert fmt == "markdown"
        assert ext == "md"
        assert "KASAN: use-after-free" in content
        assert "h-uaf-1" in content
        assert "int main" in content
        assert "s3://bughunter/crash-1/repro" in content
        assert "证据状态" in content
        assert "ext4_file_open" in content

    def test_render_json(self):
        from app.report.exporter import report_exporter

        fmt, content, ext = report_exporter.render(
            self._report(), "json", self._crash()
        )
        assert fmt == "json"
        assert ext == "json"
        data = json.loads(content)
        assert data["report_id"] == "report-1"
        assert data["crash"]["evidence_status"] == "verified"
        assert data["crash"]["poc_code"].startswith("int main")
        assert data["crash"]["evidence"]["matched_hypotheses"][0]["hypothesis_id"] == "h-uaf-1"

    def test_unsupported_format(self):
        from app.report.exporter import report_exporter

        with pytest.raises(ValueError):
            report_exporter.render(self._report(), "pdf", self._crash())
