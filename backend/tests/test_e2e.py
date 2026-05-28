"""端到端验证测试 - Phase 1 MVP 验收"""
import pytest
import asyncio
from datetime import datetime


class TestEndToEndPipeline:
    """验证完整数据流: 创建任务 → Fuzz → 崩溃聚类 → LLM 分析 → 报告生成 → 人工确认"""

    def test_harness_init(self):
        """测试 Harness 调度中心初始化"""
        from app.core.harness import harness
        assert harness is not None
        assert len(harness.active_vms) == 0

    def test_syzkaller_config_generation(self):
        """测试 syzkaller 配置生成"""
        from app.fuzz.syzkaller import syzkaller_manager
        config = syzkaller_manager.generate_config("test-task", vm_count=2)
        # 在实际环境中才会生成完整 config; 验证不崩溃即可
        assert config is not None

    def test_crash_collector_parsing(self):
        """测试崩溃收集器解析 KASAN 日志"""
        from app.crash.collector import crash_collector

        sample_log = """
KASAN: use-after-free in do_sys_open+0x123/0x456
Read of size 8 at addr ffff888000000000
CPU: 0 PID: 1234 Comm: poc Not tainted 6.1.0
Call Trace:
 [<ffffffff81111111>] do_sys_open+0x123/0x456
 [<ffffffff81222222>] __x64_sys_openat+0xabc/0xdef
 [<ffffffff81000000>] do_syscall_64+0x12/0x34
RIP: 0010:do_sys_open+0x123/0x456
RAX: 0000000000000000
RBX: ffff888000000001
"""
        crashes = crash_collector.parse_crash_log(sample_log)
        assert len(crashes) > 0
        crash = crashes[0]
        assert crash["crash_type"] == "use-after-free"
        assert len(crash["stack_trace"]) > 0
        assert len(crash["stack_hash"]) == 16
        assert crash["registers"] != {}

    def test_stack_hash_dedup(self):
        """测试栈哈希去重: 相同栈应归于同一 Bucket"""
        from app.crash.cluster import cluster_engine

        # 清空
        cluster_engine.buckets.clear()
        cluster_engine.total_crashes = 0

        # 模拟两个相同栈的崩溃
        crash1 = {
            "crash_id": "aaa111",
            "crash_type": "use-after-free",
            "stack_hash": "abcdef1234567890",
            "stack_trace": [],
            "registers": {},
            "timestamp": datetime.utcnow().isoformat(),
        }
        crash2 = {
            "crash_id": "bbb222",
            "crash_type": "use-after-free",
            "stack_hash": "abcdef1234567890",
            "stack_trace": [],
            "registers": {},
            "timestamp": datetime.utcnow().isoformat(),
        }

        c1 = cluster_engine.ingest(crash1)
        c2 = cluster_engine.ingest(crash2)

        assert c1 == c2  # 同一个 Bucket 对象
        assert c1.crash_count == 2
        assert len(cluster_engine.buckets) == 1

    def test_heuristic_triage(self):
        """测试启发式崩溃分类"""
        from app.crash.triage import llm_triage

        # 高优先级
        should_llm, reason = llm_triage.heuristic_filter({
            "crash_type": "memory_corruption / use-after-free",
        })
        assert should_llm is True
        assert "high_priority" in reason

        # 应排除
        should_llm, reason = llm_triage.heuristic_filter({
            "crash_type": "kernel_warning",
        })
        assert should_llm is False

    def test_fallback_triage(self):
        """测试无 LLM 时的回退分类"""
        from app.crash.triage import llm_triage

        result = llm_triage._fallback_classify({
            "crash_type": "memory_corruption",
        })
        assert result["classification"] == "real_vuln"
        assert result["exploitability_score"] == 7.0

    def test_report_generation(self):
        """测试报告生成（不连接数据库）"""
        from app.report.generator import ReportGenerator

        gen = ReportGenerator()
        title = gen._generate_title(
            {"crash_type": "use-after-free"},
            {
                "vulnerability_type": "use-after-free",
                "root_cause": {"subsystem": "mm"},
            },
        )
        assert "UAF" in title or "use-after-free" in title.lower()
        assert "MM" in title

    def test_pydantic_schemas(self):
        """测试 Pydantic Schema 验证"""
        from app.schemas.crash import CrashEvent, StackFrame, CrashSeverity

        event = CrashEvent(
            crash_id="test1234",
            vm_id="vm-1",
            target_os="linux_6.1",
            timestamp=datetime.utcnow(),
            crash_type="use-after-free",
            stack_trace=[StackFrame(module="vmlinux", offset="0x1234", symbol="do_sys_open")],
            stack_hash="abc123",
            registers={"RIP": "0xffff"},
            severity=CrashSeverity.HIGH,
        )
        assert event.crash_id == "test1234"
        assert event.severity == CrashSeverity.HIGH

    def test_config_loading(self):
        """测试全局配置加载"""
        from app.core.config import get_settings
        settings = get_settings()
        assert settings.app_name == "BugHunter"
        assert settings.app_version == "0.1.0"


class TestAgentCrashParsing:
    """Agent 崩溃解析测试"""

    def test_parse_full_kernel_panic(self):
        """测试完整内核 panic 日志解析"""
        import sys, os
        sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../../agent"))
        from agent import parse_crash_log, compute_stack_hash

        log = """
KASAN: use-after-free in do_sys_open+0x123/0x456
Read of size 8 at addr ffff888000000000
CPU: 0 PID: 1234 Comm: poc Not tainted 6.1.0
Call Trace:
 [<ffffffff81111111>] do_sys_open+0x123/0x456
 [<ffffffff81222222>] __x64_sys_openat+0xabc/0xdef
 [<ffffffff81000000>] do_syscall_64+0x12/0x34
RIP: 0010:do_sys_open+0x123/0x456
RAX: 0000000000000000
RBX: ffff888000000001
"""
        crashes = parse_crash_log(log)
        assert len(crashes) > 0
        c = crashes[0]
        assert c["crash_type"] == "use-after-free"
        assert len(c["stack_trace"]) > 0
        assert len(c["stack_hash"]) == 16
        assert c["registers"] != {}

    def test_compute_stack_hash_deterministic(self):
        """测试栈哈希确定性"""
        import sys, os
        sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../../agent"))
        from agent import compute_stack_hash

        frames = [
            {"module": "vmlinux", "symbol": "do_sys_open"},
            {"module": "vmlinux", "symbol": "do_syscall_64"},
        ]
        h1 = compute_stack_hash(frames)
        h2 = compute_stack_hash(frames)
        assert h1 == h2
        assert len(h1) == 16

    def test_severity_estimation(self):
        """测试严重程度估计"""
        import sys, os
        sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../../agent"))
        from agent import _estimate_severity

        assert _estimate_severity("use-after-free") == "high"
        assert _estimate_severity("out-of-bounds write") == "high"
        assert _estimate_severity("kernel_panic") == "medium"
        assert _estimate_severity("kernel_warning") == "low"


class TestOSRegistry:
    """OS 注册表测试"""

    def test_resolve_family_linux(self):
        from app.core.os_registry import resolve_family
        assert resolve_family("linux_6.1") == "linux"
        assert resolve_family("openeuler_24.03") == "linux"
        assert resolve_family("linux_custom") == "linux"

    def test_resolve_family_windows(self):
        from app.core.os_registry import resolve_family
        assert resolve_family("windows_10") == "windows"
        assert resolve_family("windows_server_2022") == "windows"
        assert resolve_family("win7") == "windows"

    def test_resolve_family_darwin(self):
        from app.core.os_registry import resolve_family
        assert resolve_family("macos_14") == "darwin"
        assert resolve_family("darwin_23") == "darwin"

    def test_resolve_family_other(self):
        from app.core.os_registry import resolve_family
        assert resolve_family("freebsd_14") == "other"
        assert resolve_family("rtos_custom") == "other"

    def test_get_os_config_preset(self):
        from app.core.os_registry import get_os_config
        cfg = get_os_config("linux_6.1")
        assert cfg.family == "linux"
        assert cfg.default_engine == "syzkaller"
        assert cfg.syzkaller_target == "linux/amd64"

    def test_get_os_config_custom(self):
        from app.core.os_registry import get_os_config
        cfg = get_os_config("linux_custom_99")
        assert cfg.family == "linux"
        assert cfg.os_id == "linux_custom_99"

    def test_select_engine_kernel(self):
        from app.core.os_registry import select_engine
        assert select_engine("linux_6.1", "kernel_driver") == "syzkaller"
        assert select_engine("windows_10", "kernel_driver") == "syzkaller"
        assert select_engine("linux_6.1", "network_stack") == "syzkaller"

    def test_select_engine_userspace(self):
        from app.core.os_registry import select_engine
        assert select_engine("linux_6.1", "system_service") == "aflpp"
        assert select_engine("windows_10", "system_service") == "dynamorio"
        assert select_engine("macos_14", "system_service") == "aflpp"

    def test_register_custom_os(self):
        from app.core.os_registry import register_custom_os
        preset = register_custom_os(
            "euleros_dev", display_name="EulerOS Dev Build",
            family="linux", image_path="/images/euleros.qcow2",
        )
        assert preset.os_id == "euleros_dev"
        assert preset.family == "linux"
        assert preset.image_path == "/images/euleros.qcow2"

    def test_list_presets_count(self):
        from app.core.os_registry import list_presets
        presets = list_presets()
        assert len(presets) == 10  # 3 linux + 2 openeuler + 3 windows + 2 macos


class TestVerificationCriteria:
    """验收标准测试"""

    def test_critical_path(self):
        """
        验证核心路径: 选择目标 → Fuzz 任务 → 崩溃聚类 → LLM 分类 → 报告草稿
        """
        # 此测试验证核心组件的可调用性，不实际启动 Fuzz
        from app.fuzz.syzkaller import syzkaller_manager
        from app.crash.collector import crash_collector
        from app.crash.cluster import cluster_engine
        from app.crash.triage import llm_triage
        from app.report.generator import ReportGenerator

        # 1. syzkaller 配置可生成
        config = syzkaller_manager.generate_config("verify-test", 2)
        assert config is not None

        # 2. 崩溃日志可解析
        crashes = crash_collector.parse_crash_log(
            "KASAN: use-after-free in ext4_file_open+0x100/0x200"
        )
        assert len(crashes) > 0

        # 3. 崩溃可聚类
        crash = crashes[0]
        crash["stack_hash"] = "testhash12345678"
        crash["crash_id"] = "e2e-test-001"
        bucket = cluster_engine.ingest(crash)
        assert bucket.crash_count >= 1

        # 4. LLM 分类可用（回退模式）
        result = llm_triage.classify(crash)
        assert "classification" in result
        assert "exploitability_score" in result

        # 5. 报告标题可生成
        gen = ReportGenerator()
        title = gen._generate_title(crash, result)
        assert len(title) > 0
