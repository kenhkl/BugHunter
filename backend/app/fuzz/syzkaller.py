"""syzkaller 封装管理 - 支持任意 OS（Linux/Windows/macOS/openEuler/自定义）"""
import os
import subprocess
import signal
import json
import time
from typing import Optional
from dataclasses import dataclass, field
from app.core.config import get_settings

settings = get_settings()


@dataclass
class SyzkallerConfig:
    """syzkaller 配置"""
    target_os: str = "linux"
    target_arch: str = "amd64"
    vm_count: int = 4
    workdir: str = ""
    http_port: int = 56741
    enable_cover: bool = True
    enable_sandbox: bool = True
    procs: int = 4
    slow_threshold: int = 1000
    fault_wait: int = 10
    use_intel_pt: bool = False
    image_path: str = ""
    kernel_path: str = ""
    focus_syscalls: list[str] = field(default_factory=list)
    focus_symbols: list[str] = field(default_factory=list)
    directives: dict = field(default_factory=dict)


def _normalize_os_key(target_os: str) -> str:
    """将带版本号的 OS 标识映射到 syzkaller OS_CONFIGS 的 key

    'linux_6.1' -> 'linux', 'openeuler_24.03' -> 'linux',
    'windows_11' -> 'windows', 'macos_14' -> 'darwin'
    """
    os_lower = target_os.lower()
    if os_lower.startswith("linux") or os_lower.startswith("openeuler"):
        return "linux"
    if os_lower.startswith("windows") or os_lower.startswith("win"):
        return "windows"
    if os_lower.startswith("darwin") or os_lower.startswith("macos"):
        return "darwin"
    return "linux"


# OS syzkaller 配置模板
OS_CONFIGS = {
    "linux": {
        "target": "linux/amd64",
        "type": "qemu",
        "kernel": "",
        "image": "",
        "cmdline": "",
    },
    "windows": {
        "target": "windows/amd64",
        "type": "qemu",
        "kernel": "",
        "image": "",
        "cmdline": "",
        "ignores": ["verifier"],
    },
    "darwin": {
        "target": "darwin/amd64",
        "type": "qemu",
        "kernel": "",
        "image": "",
        "cmdline": "",
    },
}


class SyzkallerManager:
    """syzkaller 生命周期管理器"""

    def __init__(self):
        self.bin_path = os.path.join(settings.syzkaller_path, "bin", "syz-manager")
        self.processes: dict[str, subprocess.Popen] = {}
        self.configs: dict[str, SyzkallerConfig] = {}

    def generate_config(self, task_id: str, config: SyzkallerConfig = None,
                        vm_count: int = None, workdir: str = None,
                        image_path: str = None, kernel_path: str = None) -> str:
        """根据任务参数生成 syzkaller 配置文件"""
        # Handle backward compatibility: if config is an int, treat it as vm_count
        if isinstance(config, int):
            vm_count = config
            config = None

        cfg = config or SyzkallerConfig()
        if vm_count is not None:
            cfg.vm_count = vm_count
        if image_path:
            cfg.image_path = image_path
        if kernel_path:
            cfg.kernel_path = kernel_path

        wd = workdir or os.path.join("/tmp", f"syzkaller-{task_id}")
        os.makedirs(wd, exist_ok=True)

        # 使用 normalize 函数桥接命名差异
        os_key = _normalize_os_key(cfg.target_os)
        os_config = OS_CONFIGS.get(os_key, OS_CONFIGS["linux"])

        syz_config = {
            "target": os_config["target"],
            "http": f"0.0.0.0:{cfg.http_port + hash(task_id) % 100}",
            "workdir": wd,
            "cover": cfg.enable_cover,
            "procs": cfg.procs,
            "type": os_config["type"],
            "vm": {
                "count": cfg.vm_count,
                "kernel": cfg.kernel_path or os_config.get("kernel", ""),
                "image": cfg.image_path or os_config.get("image", ""),
                "cmdline": os_config.get("cmdline", ""),
            },
            "enable_syscalls": (
                cfg.focus_syscalls
                if cfg.focus_syscalls
                else self._get_syscalls_for_os(cfg.target_os)
            ),
            "sandbox": "none" if os_key != "linux" else ("namespace" if cfg.enable_sandbox else "none"),
        }

        # Add Intel PT coverage if requested
        if cfg.use_intel_pt:
            syz_config["cover"] = True
            syz_config["type"] = "qemu"
            syz_config["vm"]["qemu_args"] = "-enable-kvm -cpu host,+pt"

        config_path = os.path.join(wd, "config.json")
        with open(config_path, "w") as f:
            json.dump(syz_config, f, indent=2)

        if cfg.directives:
            from app.fuzz.playbooks import write_directives
            write_directives(wd, cfg.directives)

        self.configs[task_id] = cfg
        return config_path

    def _get_syscalls_for_os(self, target_os: str) -> list[str]:
        """获取目标 OS 的 syscall 列表"""
        os_key = _normalize_os_key(target_os)
        if os_key == "windows":
            return ["NtCreateFile", "NtReadFile", "NtWriteFile", "NtDeviceIoControlFile",
                    "NtCreateSection", "NtMapViewOfSection"]
        elif os_key == "darwin":
            return ["open", "read", "write", "ioctl", "mmap", "fcntl"]
        else:
            return []  # Use default

    def start(self, task_id: str, config: SyzkallerConfig = None,
              workdir: str = None) -> dict:
        """启动 syzkaller 进程"""
        if task_id in self.processes:
            return {"success": False, "error": "Task already running"}

        config_path = self.generate_config(task_id, config, workdir)
        if not config_path:
            return {"success": False, "error": "Config generation failed"}

        # 启动 syz-manager
        proc = subprocess.Popen(
            [self.bin_path, "-config", config_path],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

        self.processes[task_id] = proc
        time.sleep(2)  # 等待启动

        if proc.poll() is not None:
            stderr = proc.stderr.read().decode()
            return {"success": False, "error": f"syzkaller exited early: {stderr}"}

        port = 56741 + hash(task_id) % 100
        return {
            "success": True,
            "task_id": task_id,
            "pid": proc.pid,
            "dashboard_port": port,
            "workdir": os.path.dirname(config_path),
        }

    def stop(self, task_id: str) -> dict:
        """停止 syzkaller 进程"""
        proc = self.processes.pop(task_id, None)
        if not proc:
            return {"success": False, "error": "No running task"}

        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            proc.kill()

        return {"success": True, "task_id": task_id}

    def get_status(self, task_id: str) -> dict:
        """查询 syzkaller 状态"""
        proc = self.processes.get(task_id)
        if not proc:
            return {"running": False}

        is_running = proc.poll() is None
        return {
            "running": is_running,
            "pid": proc.pid,
            "exit_code": proc.returncode if not is_running else None,
        }

    def get_coverage(self, task_id: str) -> Optional[float]:
        """读取 syzkaller 覆盖率统计"""
        workdir = os.path.join("/tmp", f"syzkaller-{task_id}")
        stats_path = os.path.join(workdir, "stats.json")
        if not os.path.exists(stats_path):
            return None
        try:
            with open(stats_path) as f:
                data = json.load(f)
            return data.get("coverage_percent")
        except Exception:
            return None

    def get_supported_os(self) -> list[str]:
        """获取支持的操作系统列表"""
        return list(OS_CONFIGS.keys())

    def get_crashes(self, task_id: str) -> list[dict]:
        """读取 syzkaller 发现的崩溃"""
        workdir = os.path.join("/tmp", f"syzkaller-{task_id}")
        crash_dir = os.path.join(workdir, "crashes")
        crashes = []

        if not os.path.isdir(crash_dir):
            return crashes

        for crash_id in os.listdir(crash_dir):
            crash_path = os.path.join(crash_dir, crash_id)
            if not os.path.isdir(crash_path):
                continue

            desc_file = os.path.join(crash_path, "description")
            desc = ""
            if os.path.isfile(desc_file):
                with open(desc_file) as f:
                    desc = f.read().strip()

            crashes.append({
                "crash_id": crash_id,
                "description": desc,
                "path": crash_path,
            })

        return crashes


# 全局单例
syzkaller_manager = SyzkallerManager()
