"""libvirt VM 生命周期管理"""
import os
import subprocess
import time
import json
from typing import Optional
from app.core.config import get_settings

settings = get_settings()


class VMManager:
    """基于 QEMU/KVM + libvirt 的虚拟机管理"""

    def __init__(self):
        self.base_image_dir = settings.vm_base_image_dir
        self._ensure_dir()

    def _ensure_dir(self):
        os.makedirs(self.base_image_dir, exist_ok=True)

    def _run_virsh(self, *args) -> tuple[int, str, str]:
        """执行 virsh 命令"""
        cmd = ["virsh"] + list(args)
        proc = subprocess.run(cmd, capture_output=True, text=True)
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()

    def create_vm(
        self,
        vm_name: str,
        image_path: str,
        memory_mb: int = 2048,
        vcpus: int = 2,
        network: str = "default",
    ) -> dict:
        """从模板镜像创建虚拟机"""
        # 创建差异磁盘 (qcow2 backing chain)
        disk_path = os.path.join(self.base_image_dir, f"{vm_name}.qcow2")
        subprocess.run(
            [
                "qemu-img", "create",
                "-f", "qcow2",
                "-b", image_path,
                "-F", "qcow2",
                disk_path,
            ],
            capture_output=True,
            text=True,
        )

        # 定义 VM XML
        xml = f"""<domain type='kvm'>
  <name>{vm_name}</name>
  <memory unit='MiB'>{memory_mb}</memory>
  <vcpu>{vcpus}</vcpu>
  <os>
    <type arch='x86_64' machine='q35'>hvm</type>
    <boot dev='hd'/>
  </os>
  <features>
    <acpi/>
    <apic/>
  </features>
  <devices>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2'/>
      <source file='{disk_path}'/>
      <target dev='vda' bus='virtio'/>
    </disk>
    <interface type='network'>
      <source network='{network}'/>
      <model type='virtio'/>
    </interface>
    <serial type='pty'>
      <target port='0'/>
    </serial>
    <console type='pty'>
      <target type='serial' port='0'/>
    </console>
    <rng model='virtio'>
      <backend model='random'>/dev/urandom</backend>
    </rng>
  </devices>
</domain>"""

        xml_path = os.path.join(self.base_image_dir, f"{vm_name}.xml")
        with open(xml_path, "w") as f:
            f.write(xml)

        # 定义并启动
        rc, out, err = self._run_virsh("define", xml_path)
        if rc != 0:
            return {"success": False, "error": f"virsh define failed: {err}"}

        rc, out, err = self._run_virsh("start", vm_name)
        if rc != 0:
            return {"success": False, "error": f"virsh start failed: {err}"}

        return {
            "success": True,
            "vm_name": vm_name,
            "disk_path": disk_path,
            "state": "running",
        }

    def destroy_vm(self, vm_name: str) -> dict:
        """强制销毁虚拟机并删除定义"""
        self._run_virsh("destroy", vm_name)
        self._run_virsh("undefine", vm_name)

        disk_path = os.path.join(self.base_image_dir, f"{vm_name}.qcow2")
        xml_path = os.path.join(self.base_image_dir, f"{vm_name}.xml")
        for p in [disk_path, xml_path]:
            if os.path.exists(p):
                os.remove(p)
        return {"success": True, "vm_name": vm_name}

    def shutdown_vm(self, vm_name: str) -> dict:
        """优雅关闭虚拟机"""
        self._run_virsh("shutdown", vm_name)
        return {"success": True, "vm_name": vm_name}

    def get_vm_state(self, vm_name: str) -> Optional[str]:
        """获取虚拟机状态"""
        rc, out, err = self._run_virsh("domstate", vm_name)
        if rc == 0:
            return out
        return None

    def list_vms(self, prefix: str = "bughunter-") -> list[str]:
        """列出所有 BugHunter VM"""
        rc, out, err = self._run_virsh("list", "--name", "--all")
        if rc != 0:
            return []
        return [name for name in out.split("\n") if name.startswith(prefix)]

    def get_vm_ip(self, vm_name: str) -> Optional[str]:
        """获取虚拟机 IP 地址"""
        rc, out, err = self._run_virsh(
            "domifaddr", vm_name, "--source", "agent"
        )
        if rc != 0 or not out:
            return None
        for line in out.split("\n"):
            parts = line.split()
            if len(parts) >= 4:
                ip = parts[3].split("/")[0]
                return ip
        return None


# 全局单例
vm_manager = VMManager()
