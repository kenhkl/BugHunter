"""Intel PT 硬件覆盖率采集模块 (Phase 3)

基于 Intel Processor Trace 的硬件辅助覆盖率反馈，
用于 Windows/macOS 内核 Fuzz 场景。
参考: https://software.intel.com/en-us/blogs/2013/09/18/processor-tracing
"""
import os
import subprocess
import json
import time
import struct
from typing import Optional
from dataclasses import dataclass, field
from app.core.config import get_settings

settings = get_settings()


@dataclass
class IntelPTConfig:
    """Intel PT 配置"""
    target_binary: str
    args: list[str] = field(default_factory=list)
    output_dir: str = ""
    mode: str = "branch"        # branch | timing | power
    buffer_size: int = 4096     # PT buffer size (pages)
    enable_tsc: bool = True     # 启用时间戳
    enable_cr3: bool = True     # 启用 CR3 过滤
    filter_kernel: bool = False # 仅内核模式
    filter_user: bool = False   # 仅用户模式
    timeout: int = 5000         # 每次执行超时 ms


class IntelPTManager:
    """Intel PT 覆盖率管理器

    核心能力:
    1. 检测 CPU 是否支持 Intel PT
    2. 通过 perf 采集 Intel PT 数据
    3. 解码 PT 数据为覆盖率信息
    4. 提供与 Fuzz 引擎的集成接口
    """

    def __init__(self):
        self._pt_available = None
        self._perf_path = None

    def is_available(self) -> bool:
        """检查 Intel PT 是否可用"""
        if self._pt_available is not None:
            return self._pt_available

        # 检查 CPU 支持
        self._pt_available = self._check_cpu_support()
        return self._pt_available

    def _check_cpu_support(self) -> bool:
        """检查 CPU 是否支持 Intel PT"""
        try:
            # 方法1: 检查 /sys/devices/intel_pt/
            if os.path.isdir("/sys/devices/intel_pt"):
                return True

            # 方法2: 检查 CPUID
            if os.path.isfile("/proc/cpuinfo"):
                with open("/proc/cpuinfo") as f:
                    content = f.read()
                    if "intel_pt" in content:
                        return True

            # 方法3: 通过 perf 检查
            perf = self._get_perf_path()
            if perf:
                result = subprocess.run(
                    [perf, "list", "hw"],
                    capture_output=True, text=True, timeout=10,
                )
                if "intel_pt" in result.stdout:
                    return True

            return False
        except Exception:
            return False

    def _get_perf_path(self) -> Optional[str]:
        """获取 perf 工具路径"""
        if self._perf_path:
            return self._perf_path

        candidates = ["perf", "/usr/bin/perf", "/usr/local/bin/perf"]
        for p in candidates:
            try:
                result = subprocess.run(
                    [p, "--version"],
                    capture_output=True, text=True, timeout=5,
                )
                if result.returncode == 0:
                    self._perf_path = p
                    return p
            except Exception:
                continue
        return None

    def get_cpu_info(self) -> dict:
        """获取 CPU 和 PT 支持信息"""
        info = {
            "intel_pt_available": self.is_available(),
            "perf_available": self._get_perf_path() is not None,
        }

        try:
            with open("/proc/cpuinfo") as f:
                for line in f:
                    if "model name" in line:
                        info["cpu_model"] = line.split(":")[1].strip()
                        break
        except Exception:
            pass

        # 检查 PT 特性
        pt_dir = "/sys/devices/intel_pt"
        if os.path.isdir(pt_dir):
            nr_addr_filters = os.path.join(pt_dir, "nr_addr_filters")
            if os.path.isfile(nr_addr_filters):
                try:
                    with open(nr_addr_filters) as f:
                        info["nr_addr_filters"] = int(f.read().strip())
                except Exception:
                    pass

        return info

    def record(self, task_id: str, config: IntelPTConfig) -> dict:
        """使用 Intel PT 录制程序执行"""
        if not self.is_available():
            return {"success": False, "error": "Intel PT not available"}

        perf = self._get_perf_path()
        if not perf:
            return {"success": False, "error": "perf not found"}

        if not os.path.isfile(config.target_binary):
            return {"success": False, "error": f"Binary not found: {config.target_binary}"}

        output_dir = config.output_dir or f"/tmp/intel_pt_{task_id}"
        os.makedirs(output_dir, exist_ok=True)

        pt_output = os.path.join(output_dir, "pt_trace")

        # 构建 perf record 命令
        cmd = [
            perf, "record",
            "-e", "intel_pt//",
            "-o", pt_output,
        ]

        if config.buffer_size:
            cmd.extend(["-m", str(config.buffer_size)])

        cmd.append("--")
        cmd.append(config.target_binary)
        cmd.extend(config.args)

        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                preexec_fn=os.setsid,
            )

            try:
                stdout, stderr = proc.communicate(timeout=config.timeout / 1000 + 5)
            except subprocess.TimeoutExpired:
                os.killpg(os.getpgid(proc.pid), 9)
                return {"success": False, "error": "Recording timed out"}

            if proc.returncode != 0:
                return {
                    "success": False,
                    "error": f"perf record failed (code {proc.returncode})",
                    "stderr": stderr.decode(errors="ignore")[:500],
                }

            return {
                "success": True,
                "task_id": task_id,
                "trace_file": pt_output,
                "output_dir": output_dir,
            }

        except Exception as e:
            return {"success": False, "error": str(e)}

    def decode_coverage(self, task_id: str, trace_file: str = None,
                        output_dir: str = None) -> dict:
        """解码 Intel PT 数据为覆盖率信息"""
        perf = self._get_perf_path()
        if not perf:
            return {"success": False, "error": "perf not found"}

        trace = trace_file or f"/tmp/intel_pt_{task_id}/pt_trace"
        if not os.path.isfile(trace):
            return {"success": False, "error": f"Trace file not found: {trace}"}

        out_dir = output_dir or os.path.dirname(trace)
        script_output = os.path.join(out_dir, "pt_coverage.json")

        # 使用 perf script 解码
        try:
            result = subprocess.run(
                [perf, "script", "-i", trace, "--itrace=i0ns", "-F", "ip,sym,insn"],
                capture_output=True, text=True, timeout=60,
            )

            if result.returncode != 0:
                return {
                    "success": False,
                    "error": "perf script failed",
                    "stderr": result.stderr[:500],
                }

            # 解析覆盖率
            coverage = self._parse_perf_script(result.stdout)

            # 保存结果
            with open(script_output, "w") as f:
                json.dump(coverage, f, indent=2)

            return {
                "success": True,
                "task_id": task_id,
                "total_ips": coverage["total_ips"],
                "unique_ips": coverage["unique_ips"],
                "unique_blocks": coverage["unique_blocks"],
                "coverage_file": script_output,
            }

        except subprocess.TimeoutExpired:
            return {"success": False, "error": "Decoding timed out"}
        except Exception as e:
            return {"success": False, "error": str(e)}

    def _parse_perf_script(self, output: str) -> dict:
        """解析 perf script 输出"""
        ips = set()
        blocks = set()
        total = 0

        for line in output.split("\n"):
            line = line.strip()
            if not line:
                continue

            parts = line.split()
            if len(parts) >= 1:
                ip_str = parts[0]
                try:
                    ip = int(ip_str, 16) if ip_str.startswith("0x") else int(ip_str)
                    ips.add(ip)
                    # 每 16 字节视为一个基本块
                    blocks.add(ip & ~0xF)
                    total += 1
                except ValueError:
                    continue

        return {
            "total_ips": total,
            "unique_ips": len(ips),
            "unique_blocks": len(blocks),
            "ip_sample": sorted(list(ips))[:50],
        }

    def run_with_coverage(self, config: IntelPTConfig) -> dict:
        """单次执行并返回覆盖率"""
        import hashlib
        task_id = hashlib.sha256(
            f"{config.target_binary}:{time.time()}".encode()
        ).hexdigest()[:12]

        record_result = self.record(task_id, config)
        if not record_result.get("success"):
            return record_result

        coverage = self.decode_coverage(
            task_id,
            record_result.get("trace_file"),
            record_result.get("output_dir"),
        )

        return coverage


# 全局单例
intel_pt_manager = IntelPTManager()
