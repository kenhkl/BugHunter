"""崩溃收集器"""
import os
import hashlib
import re
from datetime import datetime
from app.core.config import get_settings

settings = get_settings()


class CrashCollector:
    """崩溃日志解析与收集"""

    # 常见内核崩溃模式
    CRASH_PATTERNS = [
        (r"KASAN:\s+(use-after-free|out-of-bounds|double-free|stack-out-of-bounds)",
         "memory_corruption"),
        (r"BUG:\s+(.+)", "kernel_bug"),
        (r"Kernel panic\s*[-:]\s*(.+)", "kernel_panic"),
        (r"general protection fault.*ip:(.*)", "general_protection"),
        (r"WARNING:\s+(.+)", "kernel_warning"),
        (r"BUG_ON", "assertion_failure"),
        (r"NULL pointer dereference", "null_deref"),
        (r"divide error", "divide_by_zero"),
        (r"stack segment", "stack_corruption"),
    ]

    def parse_crash_log(self, log_content: str) -> list[dict]:
        """从原始日志中提取崩溃信息"""
        crashes = []

        for pattern, crash_type in self.CRASH_PATTERNS:
            for match in re.finditer(pattern, log_content, re.IGNORECASE):
                # 提取崩溃上下文（前后 20 行）
                start = max(0, match.start() - 500)
                end = min(len(log_content), match.end() + 2000)
                context = log_content[start:end]

                stack_trace = self._extract_stack_trace(context)
                registers = self._extract_registers(context)

                crashes.append({
                    "crash_id": hashlib.sha256(
                        f"{crash_type}:{match.group()}:{datetime.utcnow().isoformat()}".encode()
                    ).hexdigest()[:16],
                    "crash_type": match.group(1) if match.lastindex else crash_type,
                    "stack_trace": stack_trace,
                    "stack_hash": self._compute_stack_hash(stack_trace),
                    "registers": registers,
                    "crash_address": self._extract_crash_address(context),
                    "raw_snippet": context[:1000],
                    "evidence": {
                        "raw_log": context[:1000],
                        "source": "kernel_log",
                    },
                })
        return crashes

    def _extract_stack_trace(self, context: str) -> list[dict]:
        """提取栈回溯"""
        frames = []
        # 匹配 Call Trace 行: [<address>] function_name+offset/module
        trace_pattern = re.compile(
            r'\[\s*<([0-9a-f]+)>\s*\]\s*(\S+)\+0x([0-9a-f]+)(?:/(\S+))?'
        )
        for match in trace_pattern.finditer(context):
            frames.append({
                "module": match.group(4) or "vmlinux",
                "symbol": match.group(2),
                "offset": f"0x{match.group(3)}",
            })

        # Fallback: simple hex address lines (for architectures without symbols)
        if not frames:
            hex_pattern = re.compile(r'\b([0-9a-f]{8,16})\b.*?\[.*?\]')
            for match in hex_pattern.finditer(context):
                frames.append({
                    "module": "vmlinux",
                    "symbol": None,
                    "offset": f"0x{match.group(1)}",
                })

        return frames[:20]  # 限制栈深度

    def _extract_registers(self, context: str) -> dict:
        """提取寄存器值"""
        regs = {}
        reg_pattern = re.compile(
            r'(?:RAX|RBX|RCX|RDX|RSI|RDI|RBP|RSP|R8|R9|R10|R11|R12|R13|R14|R15'
            r'|RIP|CS|EFLAGS|CR2)\s*[=:]\s*([0-9a-f]+)',
            re.IGNORECASE,
        )
        for match in reg_pattern.finditer(context):
            regs[match.group(0).split("=")[0].strip()] = match.group(1)
        return regs

    def _extract_crash_address(self, context: str) -> str:
        """提取崩溃地址"""
        patterns = [
            r'RIP:\s*\d+:(\S+)',
            r'PC is at\s+(\S+)',
            r'ip=([0-9a-f]+)',
            r'fault addr\s+(0x[0-9a-f]+)',
        ]
        for pat in patterns:
            match = re.search(pat, context, re.IGNORECASE)
            if match:
                return match.group(1)
        return ""

    @staticmethod
    def _compute_stack_hash(stack_trace: list[dict]) -> str:
        """计算栈去重哈希"""
        key_parts = []
        for frame in stack_trace:
            key_parts.append(
                f"{frame.get('module', '')}:{frame.get('symbol', '')}"
            )
        return hashlib.sha256("|".join(key_parts).encode()).hexdigest()[:16]

    def collect_from_file(self, filepath: str) -> list[dict]:
        """从崩溃日志文件收集"""
        if not os.path.exists(filepath):
            return []
        with open(filepath, "r", errors="ignore") as f:
            content = f.read()
        return self.parse_crash_log(content)

    def collect_from_dir(self, dirpath: str) -> list[dict]:
        """从崩溃日志目录批量收集"""
        all_crashes = []
        for fname in os.listdir(dirpath):
            fpath = os.path.join(dirpath, fname)
            if os.path.isfile(fpath) and not fname.endswith(".processed"):
                crashes = self.collect_from_file(fpath)
                all_crashes.extend(crashes)
        return all_crashes


crash_collector = CrashCollector()
