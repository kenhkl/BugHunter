"""ARM64 架构支持模块 (Phase 3)

扩展 BugHunter 全流程支持 ARM64 目标架构。
包括: VM 管理、Fuzz 引擎适配、崩溃解析。
"""
import os
import subprocess
import json
from typing import Optional
from dataclasses import dataclass, field
from enum import Enum
from app.core.config import get_settings

settings = get_settings()


class ARM64Board(str, Enum):
    """支持的 ARM64 板型"""
    VIRT = "virt"               # QEMU virt (通用)
    RASPI4 = "raspi4"           # Raspberry Pi 4
    RASPI5 = "raspi5"           # Raspberry Pi 5
    JETSON = "jetson"           # NVIDIA Jetson
    GENERIC = "generic"         # 通用 ARM64


@dataclass
class ARM64Target:
    """ARM64 目标配置"""
    name: str
    board: ARM64Board = ARM64Board.VIRT
    kernel_image: str = ""
    rootfs_image: str = ""
    dtb_path: str = ""              # Device Tree Blob
    cpu_model: str = "cortex-a72"
    smp_count: int = 4
    memory_mb: int = 2048
    use_kvm: bool = False           # ARM64 宿主机上用 KVM
    use_tcg: bool = True            # QEMU TCG 模拟
    uart_console: bool = True
    extra_args: list[str] = field(default_factory=list)


class ARM64Manager:
    """ARM64 目标管理器

    核心职责:
    1. 管理 ARM64 QEMU 虚拟机
    2. 提供 ARM64 崩溃日志解析
    3. 适配 syzkaller ARM64 配置
    4. 管理交叉编译工具链
    """

    def __init__(self):
        self._qemu_path = None
        self._cross_compiler = None
        self._vm_processes: dict[str, subprocess.Popen] = {}

    def is_available(self) -> bool:
        """检查 ARM64 支持是否可用"""
        qemu = self._get_qemu_path()
        return qemu is not None

    def _get_qemu_path(self) -> Optional[str]:
        """获取 QEMU ARM64 路径"""
        if self._qemu_path:
            return self._qemu_path

        candidates = [
            "qemu-system-aarch64",
            "/usr/bin/qemu-system-aarch64",
            "/usr/local/bin/qemu-system-aarch64",
        ]
        for p in candidates:
            try:
                result = subprocess.run(
                    [p, "--version"],
                    capture_output=True, text=True, timeout=5,
                )
                if result.returncode == 0:
                    self._qemu_path = p
                    return p
            except Exception:
                continue
        return None

    def get_version(self) -> Optional[str]:
        """获取 QEMU 版本"""
        qemu = self._get_qemu_path()
        if not qemu:
            return None
        try:
            result = subprocess.run(
                [qemu, "--version"],
                capture_output=True, text=True, timeout=5,
            )
            return result.stdout.strip().split("\n")[0]
        except Exception:
            return None

    def get_cross_compiler(self) -> Optional[str]:
        """获取 ARM64 交叉编译器路径"""
        if self._cross_compiler:
            return self._cross_compiler

        candidates = [
            "aarch64-linux-gnu-gcc",
            "/usr/bin/aarch64-linux-gnu-gcc",
            "/usr/local/bin/aarch64-linux-gnu-gcc",
        ]
        for p in candidates:
            try:
                result = subprocess.run(
                    [p, "--version"],
                    capture_output=True, text=True, timeout=5,
                )
                if result.returncode == 0:
                    self._cross_compiler = p
                    return p
            except Exception:
                continue
        return None

    def build_qemu_command(self, target: ARM64Target, ssh_port: int = None) -> list[str]:
        """构建 QEMU ARM64 启动命令"""
        qemu = self._get_qemu_path()
        if not qemu:
            return []

        cmd = [qemu, "-machine", target.board.value]

        # CPU 配置
        cmd.extend(["-cpu", target.cpu_model])
        cmd.extend(["-smp", str(target.smp_count)])

        # 内存
        cmd.extend(["-m", str(target.memory_mb)])

        # 内核
        if target.kernel_image and os.path.isfile(target.kernel_image):
            cmd.extend(["-kernel", target.kernel_image])

        # DTB
        if target.dtb_path and os.path.isfile(target.dtb_path):
            cmd.extend(["-dtb", target.dtb_path])

        # 根文件系统
        if target.rootfs_image and os.path.isfile(target.rootfs_image):
            cmd.extend(["-drive", f"file={target.rootfs_image},format=qcow2,if=virtio"])

        # 控制台
        if target.uart_console:
            cmd.extend(["-serial", "mon:stdio"])
            cmd.extend(["-nographic"])

        # 网络（用于 SSH）
        if ssh_port:
            cmd.extend([
                "-netdev", f"user,id=net0,hostfwd=tcp::{ssh_port}-:22",
                "-device", "virtio-net-device,netdev=net0",
            ])

        # KVM 加速
        if target.use_kvm:
            cmd.extend(["-enable-kvm"])

        # 额外参数
        cmd.extend(target.extra_args)

        return cmd

    def start_vm(self, task_id: str, target: ARM64Target, ssh_port: int = None) -> dict:
        """启动 ARM64 VM"""
        qemu = self._get_qemu_path()
        if not qemu:
            return {"success": False, "error": "QEMU aarch64 not available"}

        if task_id in self._vm_processes:
            return {"success": False, "error": "VM already running"}

        port = ssh_port or (2200 + hash(task_id) % 1000)
        cmd = self.build_qemu_command(target, ssh_port=port)

        if not cmd:
            return {"success": False, "error": "Failed to build QEMU command"}

        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                preexec_fn=os.setsid,
            )
            self._vm_processes[task_id] = proc

            import time
            time.sleep(2)

            if proc.poll() is not None:
                stderr = proc.stderr.read().decode(errors="ignore")
                return {"success": False, "error": f"VM exited early: {stderr[:300]}"}

            return {
                "success": True,
                "task_id": task_id,
                "pid": proc.pid,
                "ssh_port": port,
                "board": target.board.value,
            }
        except Exception as e:
            return {"success": False, "error": str(e)}

    def stop_vm(self, task_id: str) -> dict:
        """停止 ARM64 VM"""
        proc = self._vm_processes.pop(task_id, None)
        if not proc:
            return {"success": False, "error": "No running VM"}

        try:
            os.killpg(os.getpgid(proc.pid), 15)
            proc.wait(timeout=15)
        except Exception:
            try:
                os.killpg(os.getpgid(proc.pid), 9)
            except Exception:
                pass

        return {"success": True, "task_id": task_id}

    def get_vm_status(self, task_id: str) -> dict:
        """查询 VM 状态"""
        proc = self._vm_processes.get(task_id)
        if not proc:
            return {"running": False}

        is_running = proc.poll() is None
        return {
            "running": is_running,
            "pid": proc.pid,
            "exit_code": proc.returncode if not is_running else None,
        }

    def generate_syzkaller_config(self, target: ARM64Target,
                                  vm_count: int = 2) -> dict:
        """生成 ARM64 syzkaller 配置"""
        config = {
            "target": "linux/arm64",
            "http": "0.0.0.0:56741",
            "workdir": "/tmp/syzkaller-arm64",
            "kernel_obj": target.kernel_image,
            "image": target.rootfs_image,
            "sshkey": "",
            "reproduce": True,
            "procs": 2,
            "type": "qemu",
            "vm": {
                "count": vm_count,
                "kernel": target.kernel_image,
                "cpu": target.smp_count,
                "mem": target.memory_mb,
                "cmdline": "console=ttyAMA0 earlycon=pl011,0x9000000",
            },
            "enable_syscalls": [
                "openat$proc", "read", "write", "close",
                "mmap", "mprotect", "munmap",
                "ioctl", "socket", "connect",
            ],
        }
        return config

    def parse_arm64_crash(self, log_content: str) -> list[dict]:
        """解析 ARM64 内核崩溃日志"""
        import re
        crashes = []

        # ARM64 特有崩溃模式
        patterns = [
            (r"Unhandled fault: (.+?) at", "arm64_fault"),
            (r"Unable to handle kernel (.+?) at virtual address", "kernel_oops"),
            (r"Internal error: Oops: (\d+)", "arm64_oops"),
            (r"KASAN: (.+?) in (\S+)", "kasan_violation"),
            (r"BUG: KASAN: (.+)", "kasan_bug"),
        ]

        for pattern, crash_type in patterns:
            for match in re.finditer(pattern, log_content, re.IGNORECASE):
                context_start = max(0, match.start() - 200)
                context_end = min(len(log_content), match.end() + 1500)
                context = log_content[context_start:context_end]

                stack = self._parse_arm64_stack(context)
                regs = self._parse_arm64_registers(context)

                crashes.append({
                    "crash_type": crash_type,
                    "crash_detail": match.group(1) if match.lastindex else "",
                    "stack_trace": stack,
                    "stack_hash": self._compute_stack_hash(stack),
                    "registers": regs,
                    "arch": "aarch64",
                    "raw_snippet": context[:800],
                })

        return crashes

    def _parse_arm64_stack(self, context: str) -> list[dict]:
        """解析 ARM64 栈回溯"""
        import re
        frames = []
        # ARM64 栈回溯格式: [<addr>] function+offset/size
        pattern = re.compile(
            r'\[\s*<([0-9a-f]+)>\s*\]\s*(\S+)\+0x([0-9a-f]+)/0x([0-9a-f]+)'
        )
        for match in pattern.finditer(context):
            frames.append({
                "module": "vmlinux",
                "symbol": match.group(2),
                "offset": f"0x{match.group(3)}",
            })

        # Fallback: PC is at function+offset
        if not frames:
            pc_match = re.search(r'PC is at (\S+)\+0x([0-9a-f]+)', context)
            if pc_match:
                frames.append({
                    "module": "vmlinux",
                    "symbol": pc_match.group(1),
                    "offset": f"0x{pc_match.group(2)}",
                })

        return frames[:20]

    def _parse_arm64_registers(self, context: str) -> dict:
        """解析 ARM64 寄存器"""
        import re
        regs = {}
        # ARM64 寄存器: x0-x30, sp, pc, pstate
        pattern = re.compile(
            r'(?:x([0-9]{1,2})|sp|pc|pstate)\s*[=:]\s*([0-9a-f]+)',
            re.IGNORECASE,
        )
        for match in pattern.finditer(context):
            reg_name = match.group(0).split("=")[0].split(":")[0].strip()
            regs[reg_name] = match.group(2)
        return regs

    @staticmethod
    def _compute_stack_hash(stack: list[dict]) -> str:
        """计算栈哈希"""
        import hashlib
        key = "|".join(f"{f.get('module','')}:{f.get('symbol','')}" for f in stack)
        return hashlib.sha256(key.encode()).hexdigest()[:16]

    def get_system_info(self) -> dict:
        """获取 ARM64 支持的系统信息"""
        return {
            "qemu_available": self.is_available(),
            "qemu_version": self.get_version(),
            "cross_compiler": self.get_cross_compiler(),
            "host_arch": self._get_host_arch(),
        }

    @staticmethod
    def _get_host_arch() -> str:
        """获取宿主机架构"""
        try:
            result = subprocess.run(
                ["uname", "-m"], capture_output=True, text=True, timeout=5,
            )
            return result.stdout.strip()
        except Exception:
            return "unknown"


# 全局单例
arm64_manager = ARM64Manager()
