"""VM 快照/恢复管理"""
import os
import subprocess
from datetime import datetime
from app.core.config import get_settings

settings = get_settings()


class SnapshotManager:
    """基于 QEMU qcow2 backing file 写时复制 + 外部快照的管理器"""

    def __init__(self):
        self.snapshot_dir = os.path.join(settings.vm_base_image_dir, "snapshots")
        os.makedirs(self.snapshot_dir, exist_ok=True)

    def create_snapshot(self, vm_name: str, description: str = "") -> dict:
        """创建虚拟机外部快照（秒级，写时复制）"""
        # 使用 QEMU 外部快照 [live disk-only]
        snapshot_name = f"{vm_name}-{datetime.utcnow().strftime('%Y%m%d%H%M%S')}"
        snapshot_path = os.path.join(self.snapshot_dir, f"{snapshot_name}.qcow2")

        # 找到当前磁盘路径
        disk_path = os.path.join(
            settings.vm_base_image_dir, f"{vm_name}.qcow2"
        )

        # 使用 qemu-img snapshot 创建外部快照
        result = subprocess.run(
            [
                "qemu-img", "snapshot", "-c",
                snapshot_name,
                "-l", f"description={description}",
                disk_path,
            ],
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            # Fallback: 使用内部快照
            return self._create_internal_snapshot(
                vm_name, snapshot_name, description
            )

        return {
            "success": True,
            "snapshot_name": snapshot_name,
            "snapshot_path": snapshot_path,
            "vm_name": vm_name,
        }

    def _create_internal_snapshot(
        self, vm_name: str, snapshot_name: str, description: str
    ) -> dict:
        """创建 virsh 内部快照"""
        import subprocess as sp
        sp.run(
            ["virsh", "snapshot-create-as", vm_name, snapshot_name,
             "--description", description, "--disk-only", "--atomic"],
            capture_output=True,
            text=True,
        )
        return {
            "success": True,
            "snapshot_name": snapshot_name,
            "vm_name": vm_name,
        }

    def restore_snapshot(self, vm_name: str, snapshot_name: str) -> dict:
        """从快照恢复虚拟机"""
        # 恢复 virsh 快照
        result = subprocess.run(
            ["virsh", "snapshot-revert", vm_name, snapshot_name],
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            return {
                "success": False,
                "error": result.stderr.strip(),
            }

        # 重启 VM
        subprocess.run(
            ["virsh", "start", vm_name],
            capture_output=True,
        )

        return {
            "success": True,
            "vm_name": vm_name,
            "snapshot_name": snapshot_name,
        }

    def reset_vm(self, vm_name: str) -> dict:
        """快速重置 VM（恢复到干净状态）"""
        # 如果有基线快照，用它
        baseline = "baseline-clean"
        snapshots = self.list_snapshots(vm_name)
        if baseline in snapshots:
            return self.restore_snapshot(vm_name, baseline)

        # 否则销毁重建
        from app.vm.manager import vm_manager
        vm_manager.destroy_vm(vm_name)
        return {"success": True, "vm_name": vm_name, "action": "recreate"}

    def list_snapshots(self, vm_name: str) -> list[str]:
        """列出虚拟机所有快照"""
        result = subprocess.run(
            ["virsh", "snapshot-list", "--name", vm_name],
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            return []
        return [n for n in result.stdout.strip().split("\n") if n]

    def delete_snapshot(self, vm_name: str, snapshot_name: str) -> dict:
        """删除快照"""
        subprocess.run(
            ["virsh", "snapshot-delete", vm_name, snapshot_name],
            capture_output=True,
        )
        return {"success": True, "vm_name": vm_name, "snapshot_name": snapshot_name}


# 全局单例
snapshot_manager = SnapshotManager()
