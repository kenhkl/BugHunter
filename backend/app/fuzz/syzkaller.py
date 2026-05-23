"""syzkaller 封装管理"""
import os
import subprocess
import signal
import json
import time
from typing import Optional
from app.core.config import get_settings

settings = get_settings()


class SyzkallerManager:
    """syzkaller 生命周期管理器"""

    def __init__(self):
        self.bin_path = os.path.join(settings.syzkaller_path, "bin", "syz-manager")
        self.config_template = os.path.join(
            os.path.dirname(__file__), "..", "..", "..", "fuzz", "syzkaller", "linux_config.json"
        )
        self.processes: dict[str, subprocess.Popen] = {}

    def generate_config(self, task_id: str, vm_count: int = 4, workdir: str = None) -> str:
        """根据任务参数生成 syzkaller 配置文件"""
        if not os.path.exists(self.config_template):
            return ""

        with open(self.config_template) as f:
            cfg = json.load(f)

        wd = workdir or os.path.join("/tmp", f"syzkaller-{task_id}")
        cfg["workdir"] = wd
        cfg["vm"]["count"] = vm_count
        cfg["http"] = f"0.0.0.0:{56741 + hash(task_id) % 100}"

        config_path = os.path.join(wd, "config.json")
        os.makedirs(wd, exist_ok=True)
        with open(config_path, "w") as f:
            json.dump(cfg, f, indent=2)

        return config_path

    def start(
        self,
        task_id: str,
        vm_count: int = 4,
        workdir: str = None,
    ) -> dict:
        """启动 syzkaller 进程"""
        if task_id in self.processes:
            return {"success": False, "error": "Task already running"}

        config_path = self.generate_config(task_id, vm_count, workdir)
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


# 全局单例
syzkaller_manager = SyzkallerManager()
