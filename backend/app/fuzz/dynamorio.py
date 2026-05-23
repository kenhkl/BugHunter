"""DynamoRIO 动态二进制插桩框架封装 (Phase 2)

提供跨平台 (x86_64/ARM64) 动态插桩能力，用于无源码二进制的覆盖率引导 Fuzz。
参考: https://dynamorio.org/
"""
import os
import subprocess
import signal
import json
import time
import shutil
from typing import Optional
from dataclasses import dataclass, field
from app.core.config import get_settings

settings = get_settings()


@dataclass
class DynamoRIOConfig:
    """DynamoRIO 运行配置"""
    target_binary: str
    args: list[str] = field(default_factory=list)
    input_dir: str = ""
    output_dir: str = ""
    coverage: bool = True
    timeout: int = 5000  # ms per execution
    arch: str = "x86_64"  # x86_64 | aarch64
    client_lib: str = ""  # 自定义插桩 client 库路径
    env_vars: dict[str, str] = field(default_factory=dict)


class DynamoRIOManager:
    """DynamoRIO 生命周期管理器

    核心职责:
    1. 管理 DynamoRIO 进程的启动/停止
    2. 通过 drrun 注入覆盖率采集 client
    3. 收集和解析覆盖率数据
    4. 支持 x86_64 和 ARM64 架构
    """

    # DynamoRIO 默认安装路径
    DEFAULT_INSTALL_PATH = "/opt/dynamorio"

    # 内置覆盖率 client 库名
    COVERAGE_CLIENT = "libdrcov.so"

    def __init__(self, install_path: str = None):
        self.install_path = install_path or getattr(
            settings, "dynamorio_path", self.DEFAULT_INSTALL_PATH
        )
        self.drrun_path = os.path.join(self.install_path, "bin64", "drrun")
        self.tools_path = os.path.join(self.install_path, "tools")
        self.processes: dict[str, subprocess.Popen] = {}
        self._coverage_data: dict[str, list[dict]] = {}

    def is_available(self) -> bool:
        """检查 DynamoRIO 是否已安装"""
        return os.path.isfile(self.drrun_path) and os.access(self.drrun_path, os.X_OK)

    def get_version(self) -> Optional[str]:
        """获取 DynamoRIO 版本"""
        if not self.is_available():
            return None
        try:
            result = subprocess.run(
                [self.drrun_path, "-version"],
                capture_output=True, text=True, timeout=10,
            )
            return result.stdout.strip()
        except Exception:
            return None

    def build_drrun_command(self, config: DynamoRIOConfig) -> list[str]:
        """构建 drrun 命令行"""
        cmd = [self.drrun_path]

        # 指定架构（交叉插桩时）
        if config.arch == "aarch64":
            aarch64_drrun = os.path.join(self.install_path, "bin64", "drrun")
            if os.path.exists(aarch64_drrun):
                cmd[0] = aarch64_drrun

        # 覆盖率采集 client
        if config.coverage:
            client_path = self._find_coverage_client(config.arch)
            if client_path:
                cmd.extend(["-c", client_path])
                # client 参数: 输出目录
                if config.output_dir:
                    cmd.extend(["-t", "drcov", "--", config.output_dir])

        # 自定义 client
        if config.client_lib and os.path.isfile(config.client_lib):
            cmd.extend(["-c", config.client_lib])

        # 目标程序
        cmd.append("--")
        cmd.append(config.target_binary)
        cmd.extend(config.args)

        return cmd

    def _find_coverage_client(self, arch: str = "x86_64") -> Optional[str]:
        """查找覆盖率采集 client 库"""
        candidates = [
            os.path.join(self.tools_path, self.COVERAGE_CLIENT),
            os.path.join(self.install_path, "tools", self.COVERAGE_CLIENT),
            os.path.join(self.install_path, "lib64", "release", self.COVERAGE_CLIENT),
        ]
        for path in candidates:
            if os.path.isfile(path):
                return path
        return None

    def start(self, task_id: str, config: DynamoRIOConfig) -> dict:
        """启动 DynamoRIO 插桩运行"""
        if task_id in self.processes:
            return {"success": False, "error": "Task already running"}

        if not self.is_available():
            return {"success": False, "error": "DynamoRIO not installed"}

        if not os.path.isfile(config.target_binary):
            return {"success": False, "error": f"Target binary not found: {config.target_binary}"}

        # 准备输出目录
        if config.output_dir:
            os.makedirs(config.output_dir, exist_ok=True)

        cmd = self.build_drrun_command(config)

        env = os.environ.copy()
        env.update(config.env_vars)

        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
                preexec_fn=os.setsid,
            )
        except OSError as e:
            return {"success": False, "error": f"Failed to start: {e}"}

        self.processes[task_id] = proc
        time.sleep(1)

        if proc.poll() is not None:
            stderr = proc.stderr.read().decode(errors="ignore")
            return {"success": False, "error": f"Exited early: {stderr[:500]}"}

        return {
            "success": True,
            "task_id": task_id,
            "pid": proc.pid,
            "command": " ".join(cmd),
        }

    def stop(self, task_id: str) -> dict:
        """停止 DynamoRIO 进程"""
        proc = self.processes.pop(task_id, None)
        if not proc:
            return {"success": False, "error": "No running task"}

        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except ProcessLookupError:
            pass

        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except ProcessLookupError:
                pass

        return {"success": True, "task_id": task_id}

    def get_status(self, task_id: str) -> dict:
        """查询运行状态"""
        proc = self.processes.get(task_id)
        if not proc:
            return {"running": False}

        is_running = proc.poll() is None
        return {
            "running": is_running,
            "pid": proc.pid,
            "exit_code": proc.returncode if not is_running else None,
        }

    def parse_coverage_data(self, output_dir: str) -> list[dict]:
        """解析 DynamoRIO drcov 输出的覆盖率数据

        drcov 输出 .cov 文件，格式为每个基本块的模块+偏移信息。
        """
        coverage = []
        if not os.path.isdir(output_dir):
            return coverage

        for fname in os.listdir(output_dir):
            if not fname.endswith(".cov"):
                continue
            fpath = os.path.join(output_dir, fname)
            try:
                blocks = self._parse_cov_file(fpath)
                coverage.extend(blocks)
            except Exception:
                continue

        return coverage

    def _parse_cov_file(self, filepath: str) -> list[dict]:
        """解析单个 .cov 文件"""
        blocks = []
        with open(filepath, "r", errors="ignore") as f:
            in_module_table = False
            in_blocks = False
            modules = {}

            for line in f:
                line = line.strip()

                if line.startswith("Module Table"):
                    in_module_table = True
                    continue
                if line.startswith("BB Table"):
                    in_module_table = False
                    in_blocks = True
                    continue

                if in_module_table and line.startswith("Columns:"):
                    continue
                if in_module_table and line:
                    parts = line.split(", ")
                    if len(parts) >= 5:
                        mod_id = int(parts[0].split(":")[1].strip())
                        modules[mod_id] = parts[3].strip()  # module path

                if in_blocks and line.startswith("module"):
                    # 格式: module[ 0]: 0x7f123456, 15
                    try:
                        parts = line.split(":")
                        mod_part = parts[0].replace("module[", "").replace("]", "").strip()
                        mod_id = int(mod_part)
                        addr_parts = parts[1].strip().split(",")
                        offset = int(addr_parts[0].strip(), 16)
                        size = int(addr_parts[1].strip()) if len(addr_parts) > 1 else 0

                        blocks.append({
                            "module": modules.get(mod_id, f"module_{mod_id}"),
                            "module_id": mod_id,
                            "offset": hex(offset),
                            "size": size,
                        })
                    except (ValueError, IndexError):
                        continue

        return blocks

    def get_coverage_summary(self, task_id: str, output_dir: str = None) -> dict:
        """获取覆盖率摘要"""
        if output_dir:
            blocks = self.parse_coverage_data(output_dir)
        else:
            blocks = self._coverage_data.get(task_id, [])

        total_blocks = len(blocks)
        modules_hit = set(b["module"] for b in blocks)

        return {
            "task_id": task_id,
            "total_blocks": total_blocks,
            "modules_hit": len(modules_hit),
            "module_list": list(modules_hit),
        }

    def run_single(self, config: DynamoRIOConfig) -> dict:
        """同步执行单次插桩运行（用于差分测试等场景）"""
        if not self.is_available():
            return {"success": False, "error": "DynamoRIO not installed"}

        cmd = self.build_drrun_command(config)
        env = os.environ.copy()
        env.update(config.env_vars)

        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True,
                timeout=config.timeout / 1000 + 5,
                env=env,
            )
            return {
                "success": result.returncode == 0,
                "returncode": result.returncode,
                "stdout": result.stdout[:2000],
                "stderr": result.stderr[:2000],
            }
        except subprocess.TimeoutExpired:
            return {"success": False, "error": "Execution timed out"}
        except OSError as e:
            return {"success": False, "error": str(e)}


# 全局单例
dynamorio_manager = DynamoRIOManager()
