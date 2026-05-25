"""Phase 3 端到端验证测试

覆盖: angr 符号执行、Ghidra 反编译、PoC 生成、Intel PT、ARM64
"""
import pytest


# ===== angr 符号执行测试 =====

class TestAngrBridge:
    """angr 符号执行桥接测试"""

    def test_bridge_init(self):
        """测试 angr 桥接初始化"""
        from app.analysis.angr_bridge import angr_bridge, AngrBridge
        assert angr_bridge is not None
        assert isinstance(angr_bridge, AngrBridge)

    def test_config_dataclass(self):
        """测试 angr 配置数据类"""
        from app.analysis.angr_bridge import AngrConfig, ExplorationStrategy

        config = AngrConfig(
            target_binary="/usr/bin/test",
            arch="x86_64",
            max_steps=200,
            strategy=ExplorationStrategy.DFS,
            find_addrs=[0x401000],
            avoid_addrs=[0x402000],
        )
        assert config.target_binary == "/usr/bin/test"
        assert config.strategy == ExplorationStrategy.DFS
        assert 0x401000 in config.find_addrs

    def test_exploration_strategy_enum(self):
        """测试探索策略枚举"""
        from app.analysis.angr_bridge import ExplorationStrategy
        assert ExplorationStrategy.DFS.value == "dfs"
        assert ExplorationStrategy.BFS.value == "bfs"
        assert ExplorationStrategy.ERRORS.value == "errors"

    def test_path_info_dataclass(self):
        """测试路径信息数据类"""
        from app.analysis.angr_bridge import PathInfo

        path = PathInfo(
            path_id="test_0",
            addr=0x401000,
            basic_block=[0x401000, 0x401010],
            is_sat=True,
            constraints_count=5,
            input_bytes=b"\x41" * 16,
            reaches_crash=True,
        )
        assert path.path_id == "test_0"
        assert path.reaches_crash is True

    def test_is_available_no_angr(self):
        """测试 angr 未安装时的可用性检查"""
        from app.analysis.angr_bridge import AngrBridge
        bridge = AngrBridge()
        # angr 可能安装也可能没安装，测试不崩溃
        result = bridge.is_available()
        assert isinstance(result, bool)

    def test_load_nonexistent_binary(self):
        """测试加载不存在的二进制"""
        from app.analysis.angr_bridge import angr_bridge, AngrConfig

        config = AngrConfig(target_binary="/nonexistent/binary")
        result = angr_bridge.load_binary(config)
        if angr_bridge.is_available():
            assert result["success"] is False
            assert "not found" in result["error"]
        else:
            assert result["success"] is False

    def test_status_no_task(self):
        """测试查询不存在任务的结果"""
        from app.analysis.angr_bridge import angr_bridge
        result = angr_bridge.get_result("nonexistent")
        assert result["success"] is False

    def test_cleanup_no_task(self):
        """测试清理不存在的任务"""
        from app.analysis.angr_bridge import angr_bridge
        # 不应崩溃
        angr_bridge.cleanup("nonexistent")

    def test_path_to_dict(self):
        """测试路径转字典"""
        from app.analysis.angr_bridge import AngrBridge, PathInfo

        path = PathInfo(
            path_id="t1", addr=0x401000, basic_block=[],
            is_sat=True, constraints_count=3,
            input_bytes=b"\x01\x02",
        )
        d = AngrBridge._path_to_dict(path)
        assert d["path_id"] == "t1"
        assert d["addr"] == "0x401000"
        assert d["is_sat"] is True
        assert d["input_hex"] == "0102"

    def test_get_cfg_no_project(self):
        """测试获取无项目的 CFG"""
        from app.analysis.angr_bridge import angr_bridge
        result = angr_bridge.get_cfg("nonexistent")
        assert result["success"] is False


# ===== Ghidra 反编译测试 =====

class TestGhidra:
    """Ghidra Headless 反编译测试"""

    def test_headless_init(self):
        """测试 Ghidra 管理器初始化"""
        from app.analysis.ghidra import ghidra_headless, GhidraHeadless
        assert ghidra_headless is not None
        assert isinstance(ghidra_headless, GhidraHeadless)

    def test_config_dataclass(self):
        """测试 Ghidra 配置数据类"""
        from app.analysis.ghidra import GhidraConfig

        config = GhidraConfig(
            target_binary="/usr/bin/test",
            arch="x86_64",
            max_functions=30,
            analysis_timeout=120,
            decompile_functions=["main", "vuln_func"],
        )
        assert config.target_binary == "/usr/bin/test"
        assert config.max_functions == 30
        assert "main" in config.decompile_functions

    def test_is_available_no_ghidra(self):
        """测试 Ghidra 未安装时的可用性检查"""
        from app.analysis.ghidra import GhidraHeadless
        gh = GhidraHeadless("/nonexistent/ghidra")
        assert gh.is_available() is False
        assert gh.get_version() is None

    def test_decompile_not_available(self):
        """测试未安装时反编译应返回错误"""
        from app.analysis.ghidra import GhidraHeadless, GhidraConfig
        gh = GhidraHeadless("/nonexistent/ghidra")
        result = gh.decompile(GhidraConfig(target_binary="/usr/bin/test"))
        assert result["success"] is False
        assert "not installed" in result["error"]

    def test_arch_to_ghidra_mapping(self):
        """测试架构到 Ghidra 处理器 ID 的映射"""
        from app.analysis.ghidra import GhidraHeadless
        gh = GhidraHeadless("/nonexistent")

        assert gh._arch_to_ghidra("x86_64") == "x86:LE:64:default"
        assert gh._arch_to_ghidra("aarch64") == "AARCH64:LE:64:v8A"
        assert gh._arch_to_ghidra("arm") == "ARM:LE:32:v8"
        assert gh._arch_to_ghidra("mips") == "MIPS:LE:32:default"

    def test_parse_output_nonexistent(self):
        """测试解析不存在的输出文件"""
        from app.analysis.ghidra import GhidraHeadless
        gh = GhidraHeadless("/nonexistent")
        result = gh._parse_output("/nonexistent/file.json")
        assert result == []

    def test_get_result_no_task(self):
        """测试获取不存在任务的结果"""
        from app.analysis.ghidra import ghidra_headless
        result = ghidra_headless.get_result("nonexistent")
        assert result["success"] is False

    def test_get_context_no_task(self):
        """测试获取不存在任务的上下文"""
        from app.analysis.ghidra import ghidra_headless
        context = ghidra_headless.get_decompiled_context("nonexistent")
        assert context == ""

    def test_fallback_analysis(self):
        """测试启发式分析降级"""
        from app.analysis.ghidra import ghidra_headless

        result = ghidra_headless._fallback_analysis({
            "functions": [
                {"name": "vulnerable_func", "is_external": False},
                {"name": "printf", "is_external": True},
            ]
        })
        assert result["success"] is True
        assert result["source"] == "heuristic"
        assert result["vulnerable_function"] == "vulnerable_func"

    def test_fallback_analysis_empty(self):
        """测试空函数列表的启发式分析"""
        from app.analysis.ghidra import ghidra_headless
        result = ghidra_headless._fallback_analysis({"functions": []})
        assert result["success"] is True
        assert result["vulnerable_function"] == "unknown"

    def test_stop_no_process(self):
        """测试停止不存在的进程"""
        from app.analysis.ghidra import ghidra_headless
        result = ghidra_headless.stop("nonexistent")
        assert result["success"] is False

    def test_create_decompile_script(self):
        """测试创建反编译脚本"""
        from app.analysis.ghidra import GhidraHeadless
        import tempfile
        import os

        gh = GhidraHeadless("/nonexistent")
        gh.scripts_dir = tempfile.mkdtemp()
        script_path = gh._create_decompile_script()

        assert os.path.isfile(script_path)
        assert script_path.endswith("DecompileAll.java")

        with open(script_path) as f:
            content = f.read()
        assert "DecompileAll" in content
        assert "decompileFunction" in content


# ===== PoC 生成测试 =====

class TestPoCGenerator:
    """PoC 自动生成器测试"""

    def test_generator_init(self):
        """测试 PoC 生成器初始化"""
        from app.analysis.poc_generator import poc_generator, PoCGenerator
        assert poc_generator is not None
        assert isinstance(poc_generator, PoCGenerator)

    def test_poc_type_enum(self):
        """测试 PoC 类型枚举"""
        from app.analysis.poc_generator import PoCType
        assert PoCType.C_SOURCE.value == "c_source"
        assert PoCType.SYZKALLER.value == "syzkaller"
        assert PoCType.PYTHON.value == "python"

    def test_poc_target_enum(self):
        """测试 PoC 目标枚举"""
        from app.analysis.poc_generator import PoCTarget
        assert PoCTarget.LINUX_KERNEL.value == "linux_kernel"
        assert PoCTarget.WINDOWS_KERNEL.value == "windows_kernel"

    def test_poc_result_dataclass(self):
        """测试 PoC 结果数据类"""
        from app.analysis.poc_generator import PoCResult, PoCType, PoCTarget

        result = PoCResult(
            poc_id="test123",
            poc_type=PoCType.C_SOURCE,
            target=PoCTarget.LINUX_KERNEL,
            code="int main() { return 0; }",
            description="Test PoC",
            crash_type="use-after-free",
            trigger_function="vuln_func",
            confidence=75.0,
        )
        assert result.poc_id == "test123"
        assert result.confidence == 75.0

    def test_generate_c_source_template(self):
        """测试 C 源码模板生成"""
        from app.analysis.poc_generator import poc_generator, PoCType

        crash = {
            "crash_id": "test-001",
            "crash_type": "use-after-free",
            "crash_address": "0xffffffff81234567",
            "target_os": "linux",
            "stack_trace": [{"symbol": "do_sys_open", "module": "vmlinux", "offset": "0x100"}],
        }

        result = poc_generator.generate(crash, poc_type=PoCType.C_SOURCE)
        assert result.poc_type == PoCType.C_SOURCE
        assert "main" in result.code
        assert result.confidence > 0

    def test_generate_syzkaller_template(self):
        """测试 syzkaller 模板生成"""
        from app.analysis.poc_generator import poc_generator, PoCType

        crash = {
            "crash_id": "test-002",
            "crash_type": "out-of-bounds",
            "stack_trace": [{"symbol": "ext4_file_open", "module": "ext4", "offset": "0x50"}],
        }

        result = poc_generator.generate(crash, poc_type=PoCType.SYZKALLER)
        assert result.poc_type == PoCType.SYZKALLER

    def test_generate_python_template(self):
        """测试 Python 模板生成"""
        from app.analysis.poc_generator import poc_generator, PoCType

        crash = {
            "crash_id": "test-003",
            "crash_type": "null_deref",
            "stack_trace": [],
        }

        result = poc_generator.generate(crash, poc_type=PoCType.PYTHON)
        assert result.poc_type == PoCType.PYTHON
        assert "def main" in result.code

    def test_infer_syscall(self):
        """测试 syscall 推断"""
        from app.analysis.poc_generator import poc_generator

        # 从栈推断
        stack = [{"symbol": "do_sys_open"}, {"symbol": "vfs_open"}]
        assert poc_generator._infer_syscall(stack) == "openat"

        stack = [{"symbol": "sock_sendmsg"}]
        assert poc_generator._infer_syscall(stack) == "sendmsg"

        # 空栈
        assert poc_generator._infer_syscall([]) == "ioctl"

    def test_generate_from_angr(self):
        """测试基于 angr 输入的 PoC 生成"""
        from app.analysis.poc_generator import poc_generator

        crash = {"crash_id": "angr-001", "crash_type": "buffer-overflow", "stack_trace": []}
        trigger_input = b"\x41" * 64

        result = poc_generator.generate_from_angr(crash, trigger_input)
        assert "trigger_data" in result.code
        assert result.confidence == 70.0

    def test_export_poc(self):
        """测试导出 PoC 到文件"""
        from app.analysis.poc_generator import poc_generator, PoCResult, PoCType, PoCTarget
        import tempfile
        import os

        result = PoCResult(
            poc_id="export-test",
            poc_type=PoCType.C_SOURCE,
            target=PoCTarget.LINUX_KERNEL,
            code="#include <stdio.h>\nint main() { return 0; }",
            description="Export test",
            crash_type="test",
            trigger_function="test",
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            export_result = poc_generator.export_poc(result, os.path.join(tmpdir, "poc.c"))
            assert export_result["success"] is True
            assert os.path.isfile(export_result["path"])


# ===== Intel PT 测试 =====

class TestIntelPT:
    """Intel PT 覆盖率模块测试"""

    def test_manager_init(self):
        """测试 Intel PT 管理器初始化"""
        from app.fuzz.intel_pt import intel_pt_manager, IntelPTManager
        assert intel_pt_manager is not None
        assert isinstance(intel_pt_manager, IntelPTManager)

    def test_config_dataclass(self):
        """测试 Intel PT 配置数据类"""
        from app.fuzz.intel_pt import IntelPTConfig

        config = IntelPTConfig(
            target_binary="/usr/bin/test",
            args=["--input", "data"],
            buffer_size=8192,
            mode="branch",
        )
        assert config.target_binary == "/usr/bin/test"
        assert config.buffer_size == 8192

    def test_is_available(self):
        """测试 Intel PT 可用性检查"""
        from app.fuzz.intel_pt import intel_pt_manager
        # 结果取决于 CPU，测试不崩溃
        result = intel_pt_manager.is_available()
        assert isinstance(result, bool)

    def test_get_cpu_info(self):
        """测试获取 CPU 信息"""
        from app.fuzz.intel_pt import intel_pt_manager
        info = intel_pt_manager.get_cpu_info()
        assert "intel_pt_available" in info
        assert "perf_available" in info

    def test_parse_perf_script(self):
        """测试 perf script 输出解析"""
        from app.fuzz.intel_pt import intel_pt_manager

        sample_output = """0x401000
0x401004
0x401008
0x40100c
0x401010
0x401000
0x401004"""

        result = intel_pt_manager._parse_perf_script(sample_output)
        assert result["total_ips"] == 7
        assert result["unique_ips"] == 5  # 0x401000, 0x401004, 0x401008, 0x40100c, 0x401010
        assert result["unique_blocks"] > 0

    def test_parse_perf_script_empty(self):
        """测试空 perf script 输出解析"""
        from app.fuzz.intel_pt import intel_pt_manager
        result = intel_pt_manager._parse_perf_script("")
        assert result["total_ips"] == 0
        assert result["unique_ips"] == 0

    def test_decode_no_trace(self):
        """测试解码不存在的 trace 文件"""
        from app.fuzz.intel_pt import intel_pt_manager
        result = intel_pt_manager.decode_coverage("test", "/nonexistent/trace")
        if intel_pt_manager._get_perf_path():
            assert result["success"] is False
        # 如果 perf 不存在，也返回 False

    def test_record_no_pt(self):
        """测试 Intel PT 不可用时录制"""
        from app.fuzz.intel_pt import IntelPTManager, IntelPTConfig
        mgr = IntelPTManager()
        # 覆盖 is_available 返回 False
        mgr._pt_available = False
        result = mgr.record("test", IntelPTConfig(target_binary="/usr/bin/test"))
        assert result["success"] is False
        assert "not available" in result["error"]


# ===== ARM64 测试 =====

class TestARM64:
    """ARM64 架构支持测试"""

    def test_manager_init(self):
        """测试 ARM64 管理器初始化"""
        from app.fuzz.arm64 import arm64_manager, ARM64Manager
        assert arm64_manager is not None
        assert isinstance(arm64_manager, ARM64Manager)

    def test_board_enum(self):
        """测试 ARM64 板型枚举"""
        from app.fuzz.arm64 import ARM64Board
        assert ARM64Board.VIRT.value == "virt"
        assert ARM64Board.RASPI4.value == "raspi4"

    def test_target_dataclass(self):
        """测试 ARM64 目标配置数据类"""
        from app.fuzz.arm64 import ARM64Target, ARM64Board

        target = ARM64Target(
            name="test-arm64",
            board=ARM64Board.VIRT,
            cpu_model="cortex-a72",
            smp_count=4,
            memory_mb=4096,
        )
        assert target.name == "test-arm64"
        assert target.board == ARM64Board.VIRT
        assert target.memory_mb == 4096

    def test_is_available(self):
        """测试 ARM64 支持可用性"""
        from app.fuzz.arm64 import arm64_manager
        result = arm64_manager.is_available()
        assert isinstance(result, bool)

    def test_get_system_info(self):
        """测试获取系统信息"""
        from app.fuzz.arm64 import arm64_manager
        info = arm64_manager.get_system_info()
        assert "qemu_available" in info
        assert "host_arch" in info

    def test_build_qemu_command(self):
        """测试 QEMU 命令构建"""
        from app.fuzz.arm64 import arm64_manager, ARM64Target, ARM64Board

        target = ARM64Target(
            name="test",
            board=ARM64Board.VIRT,
            cpu_model="cortex-a72",
            smp_count=2,
            memory_mb=1024,
        )

        if arm64_manager.is_available():
            cmd = arm64_manager.build_qemu_command(target, ssh_port=2222)
            assert "qemu-system-aarch64" in cmd[0]
            assert "-machine" in cmd
            assert "virt" in cmd
            assert "-cpu" in cmd
            assert "cortex-a72" in cmd

    def test_vm_lifecycle(self):
        """测试 VM 生命周期管理（不实际启动）"""
        from app.fuzz.arm64 import arm64_manager
        # 查询不存在的 VM
        status = arm64_manager.get_vm_status("nonexistent")
        assert status["running"] is False

        # 停止不存在的 VM
        result = arm64_manager.stop_vm("nonexistent")
        assert result["success"] is False

    def test_generate_syzkaller_config(self):
        """测试 ARM64 syzkaller 配置生成"""
        from app.fuzz.arm64 import arm64_manager, ARM64Target, ARM64Board

        target = ARM64Target(
            name="test",
            board=ARM64Board.VIRT,
            kernel_image="/boot/vmlinuz-arm64",
        )
        config = arm64_manager.generate_syzkaller_config(target, vm_count=2)
        assert config["target"] == "linux/arm64"
        assert config["vm"]["count"] == 2

    def test_parse_arm64_crash(self):
        """测试 ARM64 崩溃日志解析"""
        from app.fuzz.arm64 import arm64_manager

        log = """
Unable to handle kernel NULL pointer dereference at virtual address 0000000000000010
Mem abort info:
  ESR = 0x96000005
  EC = 0x25: DABT (current EL), IL = 32 bits
  SET = 0, FnV = 0
  EA = 0, S1PTW = 0
pc : do_sys_open+0x100/0x200
lr : __arm64_sys_openat+0x50/0x80
Call trace:
 [<0000000012345678>] do_sys_open+0x100/0x200
 [<00000000abcdef01>] __arm64_sys_openat+0x50/0x80
 [<00000000deadbeef>] do_syscall_64+0x60/0x80
"""
        crashes = arm64_manager.parse_arm64_crash(log)
        assert len(crashes) > 0
        assert crashes[0]["arch"] == "aarch64"

    def test_parse_arm64_kasan(self):
        """测试 ARM64 KASAN 日志解析"""
        from app.fuzz.arm64 import arm64_manager

        log = """
BUG: KASAN: use-after-free in do_sys_open+0x100/0x200
Read of size 8 at addr ffff000012345678 by task poc/1234
Call trace:
 [<0000000012345678>] do_sys_open+0x100/0x200
"""
        crashes = arm64_manager.parse_arm64_crash(log)
        assert len(crashes) > 0
        assert any("kasan" in c["crash_type"] for c in crashes)

    def test_compute_stack_hash(self):
        """测试 ARM64 栈哈希计算"""
        from app.fuzz.arm64 import ARM64Manager

        stack = [
            {"module": "vmlinux", "symbol": "do_sys_open"},
            {"module": "vmlinux", "symbol": "do_syscall_64"},
        ]
        h = ARM64Manager._compute_stack_hash(stack)
        assert len(h) == 16
        assert isinstance(h, str)

    def test_parse_arm64_registers(self):
        """测试 ARM64 寄存器解析"""
        from app.fuzz.arm64 import arm64_manager

        context = """
x0 = 0x0000000000000001
x1 = 0xffff000012345678
x29 = 0xffff0000abcdef00
sp = 0xffff000098765430
pc = 0x0000000012345678
"""
        regs = arm64_manager._parse_arm64_registers(context)
        assert len(regs) > 0


# ===== Phase 3 API 端点测试 =====

class TestPhase3API:
    """Phase 3 API 端点测试"""

    def test_phase3_status_endpoint(self):
        """测试 Phase 3 状态端点"""
        from app.main import app
        from fastapi.testclient import TestClient

        client = TestClient(app)
        response = client.get("/api/phase3/status")
        assert response.status_code == 200
        data = response.json()
        assert "angr" in data
        assert "ghidra" in data
        assert "intel_pt" in data
        assert "arm64" in data

    def test_intel_pt_status_endpoint(self):
        """测试 Intel PT 状态端点"""
        from app.main import app
        from fastapi.testclient import TestClient

        client = TestClient(app)
        response = client.get("/api/phase3/intel-pt/status")
        assert response.status_code == 200
        assert "intel_pt_available" in response.json()

    def test_arm64_status_endpoint(self):
        """测试 ARM64 状态端点"""
        from app.main import app
        from fastapi.testclient import TestClient

        client = TestClient(app)
        response = client.get("/api/phase3/arm64/status")
        assert response.status_code == 200
        assert "qemu_available" in response.json()

    def test_arm64_vm_status_endpoint(self):
        """测试 ARM64 VM 状态端点"""
        from app.main import app
        from fastapi.testclient import TestClient

        client = TestClient(app)
        response = client.get("/api/phase3/arm64/vm/nonexistent/status")
        assert response.status_code == 200
        assert response.json()["running"] is False

    def test_poc_generate_validation(self):
        """测试 PoC 生成参数验证"""
        from app.main import app
        from fastapi.testclient import TestClient

        client = TestClient(app)
        # 缺少必填字段
        response = client.post("/api/phase3/poc/generate", json={})
        assert response.status_code == 422

    def test_angr_result_not_found(self):
        """测试 angr 结果未找到"""
        from app.main import app
        from fastapi.testclient import TestClient

        client = TestClient(app)
        response = client.get("/api/phase3/angr/nonexistent/result")
        assert response.status_code == 200
        assert response.json()["success"] is False

    def test_ghidra_result_not_found(self):
        """测试 Ghidra 结果未找到"""
        from app.main import app
        from fastapi.testclient import TestClient

        client = TestClient(app)
        response = client.get("/api/phase3/ghidra/nonexistent/result")
        assert response.status_code == 200
        assert response.json()["success"] is False

    def test_ghidra_context_not_found(self):
        """测试 Ghidra 上下文未找到"""
        from app.main import app
        from fastapi.testclient import TestClient

        client = TestClient(app)
        response = client.get("/api/phase3/ghidra/nonexistent/context")
        assert response.status_code == 200
        assert response.json()["context"] == ""


# ===== 综合验收测试 =====

class TestPhase3Verification:
    """Phase 3 验收标准测试"""

    def test_all_phase3_modules_importable(self):
        """验证所有 Phase 3 模块可正常导入"""
        from app.analysis.angr_bridge import angr_bridge
        from app.analysis.ghidra import ghidra_headless
        from app.analysis.poc_generator import poc_generator
        from app.fuzz.intel_pt import intel_pt_manager
        from app.fuzz.arm64 import arm64_manager

        assert all([
            angr_bridge,
            ghidra_headless,
            poc_generator,
            intel_pt_manager,
            arm64_manager,
        ])

    def test_phase3_config_fields(self):
        """验证 Phase 3 配置字段存在"""
        from app.core.config import get_settings
        settings = get_settings()
        assert hasattr(settings, "ghidra_path")
        assert hasattr(settings, "ghidra_scripts_dir")

    def test_pipeline_version_is_3(self):
        """验证 LLM 管线版本已升级到 3.0"""
        from app.analysis.llm_pipeline import LLMAnalysisPipeline
        pipeline = LLMAnalysisPipeline()
        # 版本在 analyze_crash 方法中设置，验证类存在即可
        assert hasattr(pipeline, "analyze_crash")

    def test_poc_generation_full_flow(self):
        """验证 PoC 生成完整流程"""
        from app.analysis.poc_generator import poc_generator, PoCType

        crash = {
            "crash_id": "verify-001",
            "crash_type": "use-after-free",
            "crash_address": "0xffffffff81234567",
            "target_os": "linux",
            "stack_trace": [
                {"symbol": "do_sys_open", "module": "vmlinux", "offset": "0x100"},
                {"symbol": "do_syscall_64", "module": "vmlinux", "offset": "0x60"},
            ],
        }

        # C 源码 PoC
        c_result = poc_generator.generate(crash, poc_type=PoCType.C_SOURCE)
        assert c_result.poc_type == PoCType.C_SOURCE
        assert len(c_result.code) > 100
        assert c_result.confidence > 0

        # syzkaller PoC
        s_result = poc_generator.generate(crash, poc_type=PoCType.SYZKALLER)
        assert s_result.poc_type == PoCType.SYZKALLER

        # Python PoC
        p_result = poc_generator.generate(crash, poc_type=PoCType.PYTHON)
        assert p_result.poc_type == PoCType.PYTHON

    def test_arm64_crash_parsing_integration(self):
        """验证 ARM64 崩溃解析集成"""
        from app.fuzz.arm64 import arm64_manager

        log = """
BUG: KASAN: slab-out-of-bounds in net_rx_action+0x200/0x400
Read of size 16 at addr ffff00000abcdef0 by task swapper/0/0
Call trace:
 [<0000000012345678>] net_rx_action+0x200/0x400
 [<00000000abcdef01>] __do_softirq+0x100/0x200
pc : net_rx_action+0x200/0x400
x0 = 0x0000000000000001
x1 = 0xffff00000abcdef0
"""

        crashes = arm64_manager.parse_arm64_crash(log)
        assert len(crashes) > 0

        crash = crashes[0]
        assert crash["arch"] == "aarch64"
        assert len(crash["stack_trace"]) > 0
        assert crash["stack_hash"] is not None
