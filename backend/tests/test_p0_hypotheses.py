"""P0.2 测试：白/灰盒假设构建与验证闭环"""
import pytest


class TestHypothesisBuilder:
    def test_normalize_external_hypothesis(self):
        from app.analysis.hypotheses import hypothesis_builder

        h = hypothesis_builder.normalize({
            "title": "manual check",
            "target": "do_sys_open",
        })
        assert h["source"] == "manual"
        assert h["id"].startswith("h-")
        assert h["status"] == "proposed"
        assert h["test_plan"]["focus"] == "do_sys_open"

    def test_from_rag_hits(self):
        from app.analysis.hypotheses import hypothesis_builder

        hits = [{
            "cve_id": "CVE-2024-0001",
            "title": "UAF in ext4",
            "description": "use-after-free in ext4",
            "score": 0.82,
            "severity": "HIGH",
            "cwe_ids": ["CWE-416"],
        }]
        items = hypothesis_builder.from_rag_hits(hits)
        assert len(items) == 1
        assert items[0]["source"] == "rag"
        assert items[0]["confidence"] == 82.0
        assert items[0]["cve_id"] == "CVE-2024-0001"
        assert items[0]["evidence"]["similarity"] == 0.82

    def test_build_with_ghidra_angr_patch_cve(self):
        from app.analysis.hypotheses import hypothesis_builder

        hypotheses = hypothesis_builder.build(
            crash={
                "crash_type": "use-after-free",
                "stack_trace": [{"symbol": "ext4_file_open", "module": "vmlinux"}],
            },
            use_rag=False,
            cves=[{"cve_id": "CVE-2024-0002", "title": "ext4 UAF", "description": "desc"}],
            patches=[{
                "title": "fix ext4 race",
                "target": "ext4_file_open",
                "vulnerability_type": "use-after-free",
                "patch": "--- a/fs/ext4/file.c\n+++ b/fs/ext4/file.c\n",
            }],
            ghidra={
                "success": True,
                "vulnerable_function": "ext4_file_open",
                "vulnerability_type": "use-after-free",
                "root_cause": "race condition",
                "confidence": 77,
                "source": "llm+ghidra",
            },
            angr={
                "success": True,
                "crash_addr": "0x401000",
                "task_id": "angr-1",
                "found": [{"input_hex": "deadbeef"}],
            },
        )
        sources = {h["source"] for h in hypotheses}
        assert sources == {"cve", "patch_diff", "ghidra", "angr"}

        ghidra_h = next(h for h in hypotheses if h["source"] == "ghidra")
        assert ghidra_h["target"] == "ext4_file_open"
        assert ghidra_h["confidence"] == 77.0

        angr_h = next(h for h in hypotheses if h["source"] == "angr")
        assert angr_h["trigger_input_hex"] == "deadbeef"
        assert angr_h["confidence"] == 70.0
        assert angr_h["evidence"]["satisfiable"] is True

        patch_h = next(h for h in hypotheses if h["source"] == "patch_diff")
        assert patch_h["test_plan"]["mode"] == "whitebox"
        assert "patch" in patch_h["evidence"]

    def test_merge_dedupes_and_preserves_confirmed(self):
        from app.analysis.hypotheses import hypothesis_builder

        existing = [{
            "id": "h1",
            "source": "cve",
            "cve_id": "CVE-1",
            "title": "old",
            "confidence": 40,
            "status": "confirmed",
            "evidence": {"a": 1},
        }]
        new = [{
            "id": "h2",
            "source": "cve",
            "cve_id": "CVE-1",
            "title": "new",
            "confidence": 90,
            "status": "proposed",
            "evidence": {"b": 2},
        }]
        merged = hypothesis_builder.merge(existing, new)
        assert len(merged) == 1
        assert merged[0]["confidence"] == 90
        assert merged[0]["status"] == "confirmed"
        assert merged[0]["evidence"] == {"a": 1, "b": 2}

    def test_match_crash_and_mark_verified(self):
        from app.analysis.hypotheses import hypothesis_builder

        hypotheses = [
            hypothesis_builder.normalize({
                "title": "ext4 UAF",
                "source": "ghidra",
                "target": "ext4_file_open",
                "vulnerability_type": "use-after-free",
                "confidence": 60,
            }),
            hypothesis_builder.normalize({
                "title": "unrelated",
                "source": "cve",
                "cve_id": "CVE-2024-9999",
                "target": "mmap",
                "vulnerability_type": "out-of-bounds",
            }),
        ]
        crash = {
            "crash_id": "c-1",
            "crash_type": "use-after-free",
            "stack_trace": [{"module": "vmlinux", "symbol": "ext4_file_open"}],
        }

        matches = hypothesis_builder.match_crash(crash, hypotheses)
        assert len(matches) == 1
        assert matches[0]["hypothesis_id"] == hypotheses[0]["id"]
        assert matches[0]["score"] >= 0.8

        updated = hypothesis_builder.mark_verified(hypotheses, crash, matches)
        assert updated[0]["status"] == "confirmed"
        assert updated[0]["confirmed_by"] == "c-1"
        assert updated[0]["confidence"] >= 80
        assert updated[1]["status"] == "proposed"

    def test_match_cve_and_poc_input(self):
        from app.analysis.hypotheses import hypothesis_builder

        h = hypothesis_builder.normalize({
            "title": "angr input",
            "source": "angr",
            "target": "parse",
            "trigger_input_hex": "deadbeef",
            "cve_id": "CVE-2024-0100",
        })
        crash = {
            "crash_id": "c-2",
            "crash_type": "CVE-2024-0100 overflow",
            "poc_code": "input = bytes.fromhex('deadbeef')",
            "stack_trace": [],
        }
        matches = hypothesis_builder.match_crash(crash, [h])
        assert matches
        assert "cve:CVE-2024-0100" in matches[0]["reasons"]
        assert "poc_match" in matches[0]["reasons"]
