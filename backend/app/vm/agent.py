"""VM 内 Agent 部署与管理"""
import os
import subprocess
import time
from typing import Optional
from app.core.config import get_settings

settings = get_settings()


class AgentManager:
    """VM 内 Agent 的部署、监控与管理"""

    def __init__(self):
        self.agent_binary_path = os.path.join(
            os.path.dirname(__file__), "..", "..", "..", "agent", "agent.py"
        )

    async def deploy_agent(
        self, vm_ip: str, vm_id: str, target_os: str, harness_url: str = "http://harness:8000"
    ) -> dict:
        """通过 SSH 部署 Agent 到目标 VM"""
        agent_dir = "/opt/bughunter-agent"

        # 1. 创建目录
        self._ssh(vm_ip, f"sudo mkdir -p {agent_dir}")

        # 2. 复制 agent.py
        self._scp(self.agent_binary_path, f"{vm_ip}:{agent_dir}/agent.py")

        # 3. 创建 systemd 服务
        service_content = f"""[Unit]
Description=BugHunter VM Agent
After=network.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 {agent_dir}/agent.py
Environment=VM_ID={vm_id}
Environment=TARGET_OS={target_os}
Environment=HARNESS_URL={harness_url}
Environment=CRASH_DIR=/tmp/bughunter-crashes
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
"""
        self._ssh(vm_ip, f"echo '{service_content}' | sudo tee /etc/systemd/system/bughunter-agent.service")

        # 4. 启用并启动
        self._ssh(vm_ip, "sudo systemctl daemon-reload")
        self._ssh(vm_ip, "sudo systemctl enable bughunter-agent")
        self._ssh(vm_ip, "sudo systemctl start bughunter-agent")

        # 5. 确保崩溃目录存在
        self._ssh(vm_ip, "sudo mkdir -p /tmp/bughunter-crashes")

        return {
            "success": True,
            "vm_id": vm_id,
            "vm_ip": vm_ip,
            "agent_status": "running",
        }

    def check_agent_health(self, vm_ip: str) -> dict:
        """检查 Agent 健康状态"""
        rc, out, err = self._ssh_with_output(
            vm_ip, "systemctl is-active bughunter-agent"
        )
        is_running = out.strip() == "active"
        return {
            "vm_ip": vm_ip,
            "agent_running": is_running,
            "status": out.strip() if is_running else "down",
        }

    def get_agent_logs(self, vm_ip: str, lines: int = 50) -> str:
        """获取 Agent 日志"""
        rc, out, err = self._ssh_with_output(
            vm_ip, f"journalctl -u bughunter-agent -n {lines} --no-pager"
        )
        return out

    def restart_agent(self, vm_ip: str) -> dict:
        """重启 Agent"""
        self._ssh(vm_ip, "sudo systemctl restart bughunter-agent")
        return {"success": True, "vm_ip": vm_ip}

    # ---- Helpers ----
    def _ssh(self, host: str, cmd: str) -> None:
        subprocess.run(
            ["ssh", "-o", "StrictHostKeyChecking=no",
             "-o", "ConnectTimeout=10",
             f"root@{host}", cmd],
            capture_output=True,
            timeout=30,
        )

    def _ssh_with_output(self, host: str, cmd: str) -> tuple[int, str, str]:
        proc = subprocess.run(
            ["ssh", "-o", "StrictHostKeyChecking=no",
             "-o", "ConnectTimeout=10",
             f"root@{host}", cmd],
            capture_output=True,
            text=True,
            timeout=30,
        )
        return proc.returncode, proc.stdout, proc.stderr

    def _scp(self, local: str, remote: str) -> None:
        subprocess.run(
            ["scp", "-o", "StrictHostKeyChecking=no",
             "-o", "ConnectTimeout=10",
             local, f"root@{remote}"],
            capture_output=True,
            timeout=30,
        )


# 全局单例
agent_manager = AgentManager()
