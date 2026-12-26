"""P1-1 测试：OS Playbook、假设驱动 Fuzz 指令与假设生命周期"""
import json


class TestPlaybooks:
    def test_playbook_by_family(self):
        from app.fuzz.playbooks import get_playbook

        linux = get_playbook("linux_6.1")
        assert linux["name"] == "linux-kernel"
        assert "ioctl" in linux["syscalls"]

        windows = get_playbook("windows_11")
        assert windows["family"] == "windows"
        assert windows["engine"] == "dynamorio"
        assert "NtDeviceIoControlFile" in windows["syscalls"]

        darwin = get_playbook("macos_14")
        assert darwin["family"] == "darwin"

        other = get_playbook("freebsd_14")
        assert other["family"] == "other"

    def test_playbook_scope_engine_hint(self):
        from app.fuzz.playbooks import get_playbook

        linux_user = get_playbook("linux_6.1", scope="system_service")
        assert linux_user["scope_hint"] == "userspace"
        assert linux_user["engine"] == "aflpp"

        win_user = get_playbook("windows_10", scope="system_service")
        assert win_user["engine"] == "dynamorio"

        kernel = get_playbook("linux_6.1", scope="kernel_driver")
        assert kernel["scope_hint"] == "kernel"


class TestFuzzDirectives:
    def test_blackbox_directives(self):
        from app.fuzz.playbooks import build_fuzz_directives, get_playbook

        playbook = get_playbook("linux_6.1")
        directives = build_fuzz_directives("blackbox", [], playbook, target_os="linux_6.1", scope="kernel_driver")
        assert directives["strategy"] == "coverage_guided"
        assert directives["focus_syscalls"] == []
        assert "ioctl" in directives["dictionary"]

    def test_hypothesis_directed_directives(self):
        from app.fuzz.playbooks import build_fuzz_directives, get_playbook

        playbook = get_playbook("linux_6.1")
        hypotheses = [{
            "id": "h-uaf-1",
            "source": "ghidra",
            "target": "ext4_file_open",
            "vulnerability_type": "use-after-free",
            "cve_id": "CVE-2024-0001",
            "description": "ioctl path triggers ext4 race",
            "confidence": 77,
            "trigger_input_hex": "deadbeef",
        }]
        directives = build_fuzz_directives(
            "whitebox", hypotheses, playbook,
            target_os="linux_6.1", scope="kernel_driver",
        )
        assert directives["strategy"] == "hypothesis_directed"
        assert directives["focus_symbols"] == ["ext4_file_open"]
        assert "ioctl" in directives["focus_syscalls"]
        assert "CVE-2024-0001" in directives["dictionary"]
        assert "ext4_file_open" in directives["dictionary"]
        assert directives["seed_inputs"] == [
            {"hypothesis_id": "h-uaf-1", "data_hex": "deadbeef"}
        ]
        assert directives["hypotheses"][0]["id"] == "h-uaf-1"

    def test_explicit_syscalls_from_hypothesis(self):
        from app.fuzz.playbooks import build_fuzz_directives, get_playbook

        playbook = get_playbook("linux_6.1")
        directives = build_fuzz_directives(
            "graybox",
            [{"id": "h2", "target": "drv_ioctl", "syscalls": ["ioctl", "open"]}],
            playbook,
        )
        assert "ioctl" in directives["focus_syscalls"]
        assert "open" in directives["focus_syscalls"]


class TestMaterializeAflInputs:
    def test_writes_seeds_and_dictionary(self, tmp_path):
        from app.fuzz.playbooks import materialize_afl_inputs

        directives = {
            "seed_inputs": [
                {"hypothesis_id": "h-1", "data_hex": "deadbeef"},
                {"hypothesis_id": "bad", "data_hex": "not-hex"},
            ],
            "dictionary": ["CVE-2024-0001", "ext4_file_open"],
        }
        input_dir = tmp_path / "seeds"
        dict_path = tmp_path / "dict.txt"
        result = materialize_afl_inputs(directives, str(input_dir), str(dict_path))
        assert len(result["seeds_written"]) == 1
        seed_file = input_dir / "hyp_h-1"
        assert seed_file.read_bytes() == b"\xde\xad\xbe\xef"
        assert result["dictionary_path"] == str(dict_path)
        dict_content = dict_path.read_text()
        assert '"CVE-2024-0001"' in dict_content
        assert '"ext4_file_open"' in dict_content


class TestSyzkallerDirectives:
    def test_generate_config_uses_focus_syscalls_and_writes_directives(self, tmp_path):
        from app.fuzz.syzkaller import SyzkallerConfig, SyzkallerManager

        manager = SyzkallerManager()
        directives = {
            "mode": "whitebox",
            "strategy": "hypothesis_directed",
            "focus_syscalls": ["ioctl", "open"],
            "hypotheses": [{"id": "h-1"}],
        }
        config = SyzkallerConfig(
            target_os="linux_6.1",
            focus_syscalls=["ioctl", "open"],
            directives=directives,
        )
        config_path = manager.generate_config(
            "task-syz-1", config=config, workdir=str(tmp_path)
        )
        syz_config = json.loads((tmp_path / "config.json").read_text())
        assert config_path.endswith("config.json")
        assert syz_config["enable_syscalls"] == ["ioctl", "open"]
        saved_directives = json.loads((tmp_path / "directives.json").read_text())
        assert saved_directives["strategy"] == "hypothesis_directed"


class TestHypothesisLifecycle:
    def test_mark_verifying_and_completed(self):
        from app.analysis.hypotheses import hypothesis_builder

        hypotheses = [
            hypothesis_builder.normalize({"title": "h1", "target": "ipc"}),
            hypothesis_builder.normalize({"title": "h2", "target": "mm", "status": "confirmed"}),
        ]
        started = hypothesis_builder.mark_verifying(hypotheses, "task-1")
        assert started[0]["status"] == "verifying"
        assert started[0]["verifying_task"] == "task-1"
        assert started[1]["status"] == "confirmed"

        completed = hypothesis_builder.mark_task_completed(started, "task-1")
        assert completed[0]["status"] == "rejected"
        assert completed[0]["rejected_reason"] == "not_reproduced_in_task"
        assert completed[1]["status"] == "confirmed"

    def test_mark_task_failed_reverts_to_proposed(self):
        from app.analysis.hypotheses import hypothesis_builder

        hypotheses = [hypothesis_builder.normalize({"title": "h1", "target": "ipc"})]
        started = hypothesis_builder.mark_verifying(hypotheses, "task-2")
        failed = hypothesis_builder.mark_task_failed(started, "task-2")
        assert failed[0]["status"] == "proposed"
        assert "verifying_task" not in failed[0]
