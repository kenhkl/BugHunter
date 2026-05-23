"""AFL++ 封装 (Phase 2)

覆盖率引导的用户态程序 Fuzz 引擎。
支持: 启动/停止/覆盖率收集/种子同步。
参考: https://github.com/AFLplusplus/AFLplusplus
"""
import os
import subprocess
import signal
import json
import time
import shutil
import glob
from typing import Optional
from dataclasses import dataclass, field
from app.core.config import get_settings

settings = get_settings()


@dataclass
class AFLppConfig:
    """AFL++ 运行配置"""
    target_binary: str
    input_dir: str  # 种子输入目录
    output_dir: str  # 输出目录 (findings)
    args: list[str] = field(default_factory=list)
    timeout: int = 5000  # ms per execution
    memory_limit: int = 256  # MB
    dictionary: str = ""  # 字典文件路径
    cmplog_binary: str = ""  # CMPLOG 二进制路径
    use_qemu: bool = False  # 是否使用 QEMU 模式（无源码）
    use_unicorn: bool = False  # 是否使用 Unicorn 模式
    env_vars: dict[str, str] = field(default_factory=dict)
    master: bool = True  # 是否为 master 实例（-M）
    instance_name: str = "fuzz0"  # 实例名称
    parallel_count: int = 1  # 并行实例数


class AFLppManager:
    """AFL++ 生命周期管理器

    核心职责:
    1. 管理 AFL++ fuzzer 进程的启动/停止
    2. 收集覆盖率和 crash 信息
    3. 支持多实例并行 Fuzz
    4. 支持 QEMU 模式（无源码二进制）
    """

    DEFAULT_INSTALL_PATH = "/opt/AFLplusplus"

    def __init__(self, install_path: str = None):
        self.install_path = install_path or getattr(
            settings, "aflpp_path", self.DEFAULT_INSTALL_PATH
        )
        self.afl_fuzz_path = os.path.join(self.install_path, "afl-fuzz")
        self.processes: dict[str, dict] = {}  # task_id -> {master: Popen, instances: [...]}
        self._crash_cache: dict[str, list[dict]] = {}

    def is_available(self) -> bool:
        """检查 AFL++ 是否已安装"""
        return os.path.isfile(self.afl_fuzz_path) and os.access(self.afl_fuzz_path, os.X_OK)

    def get_version(self) -> Optional[str]:
        """获取 AFL++ 版本"""
        if not self.is_available():
            return None
        try:
            result = subprocess.run(
                [self.afl_fuzz_path, "-V"],
                capture_output=True, text=True, timeout=10,
            )
            return result.stdout.strip()
        except Exception:
            return None

    def build_afl_command(self, config: AFLppConfig, instance_id: int = 0) -> list[str]:
        """构建 afl-fuzz 命令行"""
        cmd = [self.afl_fuzz_path]

        # 内存限制
        cmd.extend(["-m", str(config.memory_limit)])

        # 超时
        cmd.extend(["-t", str(config.timeout)])

        # 字典
        if config.dictionary and os.path.isfile(config.dictionary):
            cmd.extend(["-x", config.dictionary])

        # QEMU 模式
        if config.use_qemu:
            cmd.append("-Q")

        # Unicorn 模式
        if config.use_unicorn:
            cmd.append("-U")

        # CMPLOG
        if config.cmplog_binary and os.path.isfile(config.cmplog_binary):
            cmd.extend(["-c", config.cmplog_binary])

        # 实例类型
        if config.master:
            cmd.extend(["-M", f"{config.instance_name}_{instance_id}"])
        else:
            cmd.extend(["-S", f"{config.instance_name}_{instance_id}"])

        # 输入输出目录
        cmd.extend(["-i", config.input_dir])
        cmd.extend(["-o", config.output_dir])

        # 目标程序
        cmd.append("--")
        cmd.append(config.target_binary)
        cmd.extend(config.args)

        return cmd

    def _prepare_dirs(self, config: AFLppConfig):
        """准备必要的目录结构"""
        os.makedirs(config.input_dir, exist_ok=True)
        os.makedirs(config.output_dir, exist_ok=True)

        # 如果输入目录为空，创建一个初始种子
        if not os.listdir(config.input_dir):
            seed_path = os.path.join(config.input_dir, "seed_default")
            with open(seed_path, "wb") as f:
                f.write(b"\x00" * 64)

    def start(self, task_id: str, config: AFLppConfig) -> dict:
        """启动 AFL++ Fuzz 任务"""
        if task_id in self.processes:
            return {"success": False, "error": "Task already running"}

        if not self.is_available():
            return {"success": False, "error": "AFL++ not installed"}

        if not os.path.isfile(config.target_binary):
            return {"success": False, "error": f"Target binary not found: {config.target_binary}"}

        self._prepare_dirs(config)

        # 设置 AFL++ 环境变量
        env = os.environ.copy()
        env.update(config.env_vars)
        env["AFL_SKIP_CPUFREQ"] = "1"  # 跳过 CPU 频率检查
        env["AFL_NO_UI"] = "1"  # 无 UI 模式（适合服务端）
        env["AFL_NO_AFFINITY"] = "1"  # 避免 CPU 亲和性问题

        instances = []
        instance_count = min(config.parallel_count, 8)  # 最多 8 个并行实例

        for i in range(instance_count):
            instance_config = AFLppConfig(
                target_binary=config.target_binary,
                input_dir=config.input_dir,
                output_dir=config.output_dir,
                args=config.args,
                timeout=config.timeout,
                memory_limit=config.memory_limit,
                dictionary=config.dictionary,
                cmplog_binary=config.cmplog_binary,
                use_qemu=config.use_qemu,
                use_unicorn=config.use_unicorn,
                env_vars=config.env_vars,
                master=(i == 0),  # 第一个为 master，其余为 secondary
                instance_name=config.instance_name,
            )

            cmd = self.build_afl_command(instance_config, i)

            try:
                proc = subprocess.Popen(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    env=env,
                    preexec_fn=os.setsid,
                )
                instances.append({
                    "pid": proc.pid,
                    "process": proc,
                    "instance_id": i,
                    "is_master": i == 0,
                })
            except OSError as e:
                # 清理已启动的实例
                for inst in instances:
                    try:
                        os.killpg(os.getpgid(inst["process"].pid), signal.SIGTERM)
                    except ProcessLookupError:
                        pass
                return {"success": False, "error": f"Failed to start instance {i}: {e}"}

        self.processes[task_id] = {
            "instances": instances,
            "config": config,
            "started_at": time.time(),
        }

        time.sleep(2)

        # 检查是否所有实例都在运行
        running = sum(1 for inst in instances if inst["process"].poll() is None)
        if running == 0:
            stderr = instances[0]["process"].stderr.read().decode(errors="ignore")
            del self.processes[task_id]
            return {"success": False, "error": f"All instances exited: {stderr[:500]}"}

        return {
            "success": True,
            "task_id": task_id,
            "instances": [{"pid": inst["pid"], "is_master": inst["is_master"]} for inst in instances],
            "output_dir": config.output_dir,
        }

    def stop(self, task_id: str) -> dict:
        """停止 AFL++ Fuzz 任务"""
        task_info = self.processes.pop(task_id, None)
        if not task_info:
            return {"success": False, "error": "No running task"}

        stopped = 0
        for inst in task_info["instances"]:
            try:
                os.killpg(os.getpgid(inst["process"].pid), signal.SIGTERM)
                stopped += 1
            except ProcessLookupError:
                pass

        # 等待进程退出
        for inst in task_info["instances"]:
            try:
                inst["process"].wait(timeout=10)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(os.getpgid(inst["process"].pid), signal.SIGKILL)
                except ProcessLookupError:
                    pass

        return {"success": True, "task_id": task_id, "stopped_instances": stopped}

    def get_status(self, task_id: str) -> dict:
        """查询 Fuzz 状态"""
        task_info = self.processes.get(task_id)
        if not task_info:
            return {"running": False}

        running_instances = []
        for inst in task_info["instances"]:
            is_running = inst["process"].poll() is None
            running_instances.append({
                "instance_id": inst["instance_id"],
                "pid": inst["pid"],
                "is_master": inst["is_master"],
                "running": is_running,
                "exit_code": inst["process"].returncode if not is_running else None,
            })

        return {
            "running": any(i["running"] for i in running_instances),
            "task_id": task_id,
            "elapsed_seconds": int(time.time() - task_info["started_at"]),
            "instances": running_instances,
        }

    def get_crashes(self, task_id: str) -> list[dict]:
        """获取发现的 crashes"""
        task_info = self.processes.get(task_id)
        if not task_info:
            return self._crash_cache.get(task_id, [])

        config = task_info["config"]
        crash_dir = os.path.join(config.output_dir, "crashes")

        if not os.path.isdir(crash_dir):
            return []

        crashes = []
        for crash_file in sorted(glob.glob(os.path.join(crash_dir, "id:*"))):
            fname = os.path.basename(crash_file)
            parts = fname.split(",")
            crash_info = {
                "file": fname,
                "path": crash_file,
                "size": os.path.getsize(crash_file),
            }
            for part in parts:
                if part.startswith("sig:"):
                    crash_info["signal"] = part[4:]
                elif part.startswith("src:"):
                    crash_info["source"] = part[4:]
                elif part.startswith("op:"):
                    crash_info["operation"] = part[3:]
                elif part.startswith("time:"):
                    crash_info["time"] = part[5:]
            crashes.append(crash_info)

        self._crash_cache[task_id] = crashes
        return crashes

    def get_coverage_stats(self, task_id: str) -> dict:
        """获取覆盖率统计"""
        task_info = self.processes.get(task_id)
        if not task_info:
            return {}

        config = task_info["config"]
        fuzzer_stats = {}

        # 读取 fuzzer_stats 文件（master 实例）
        for inst in task_info["instances"]:
            if inst["is_master"]:
                stats_dir = os.path.join(
                    config.output_dir,
                    f"{config.instance_name}_{inst['instance_id']}",
                )
                stats_file = os.path.join(stats_dir, "fuzzer_stats")
                if os.path.isfile(stats_file):
                    try:
                        with open(stats_file) as f:
                            for line in f:
                                if ":" in line:
                                    key, val = line.split(":", 1)
                                    fuzzer_stats[key.strip()] = val.strip()
                    except Exception:
                        pass
                break

        return {
            "task_id": task_id,
            "execs_done": int(fuzzer_stats.get("execs_done", 0)),
            "execs_per_sec": float(fuzzer_stats.get("exec_speed", 0)),
            "paths_total": int(fuzzer_stats.get("paths_total", 0)),
            "paths_favored": int(fuzzer_stats.get("paths_favored", 0)),
            "unique_crashes": int(fuzzer_stats.get("unique_crashes", 0)),
            "unique_hangs": int(fuzzer_stats.get("unique_hangs", 0)),
            "bitmap_coverage": float(fuzzer_stats.get("bitmap_cvg", 0)),
            "run_time": int(fuzzer_stats.get("run_time", 0)),
        }

    def import_seeds(self, task_id: str, seed_dir: str) -> dict:
        """导入种子到输入目录"""
        task_info = self.processes.get(task_id)
        if not task_info:
            return {"success": False, "error": "Task not found"}

        config = task_info["config"]
        imported = 0

        if not os.path.isdir(seed_dir):
            return {"success": False, "error": f"Seed dir not found: {seed_dir}"}

        for fname in os.listdir(seed_dir):
            src = os.path.join(seed_dir, fname)
            if os.path.isfile(src):
                dst = os.path.join(config.input_dir, f"imported_{fname}")
                shutil.copy2(src, dst)
                imported += 1

        return {"success": True, "imported": imported}


# 全局单例
aflpp_manager = AFLppManager()
