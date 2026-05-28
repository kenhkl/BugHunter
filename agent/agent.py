"""VM 内 Agent - 崩溃收集与上报

在 fuzzing VM 内运行，定期扫描崩溃目录，
解析崩溃日志，收集 reproducer，上报到 Harness。
"""
import hashlib
import json
import os
import re
import socket
import sys
import time
from datetime import datetime, timezone

import requests

# ---- 配置 ----
HARNESS_URL = os.getenv("HARNESS_URL", "http://localhost:8000")
CRASH_DIR = os.getenv("CRASH_DIR", "/tmp/syzkaller/crashes")
POLL_INTERVAL = int(os.getenv("POLL_INTERVAL", "5"))
VM_ID = os.getenv("VM_ID", socket.gethostname())
TARGET_OS = os.getenv("TARGET_OS", "linux_6.1")

# ---- 崩溃模式 ----
CRASH_PATTERNS = [
    (r"KASAN:\s+(use-after-free|out-of-bounds|double-free|stack-out-of-bounds)",
     "memory_corruption"),
    (r"BUG:\s+(.+)", "kernel_bug"),
    (r"Kernel panic\s*[-:]\s*(.+)", "kernel_panic"),
    (r"general protection fault.*ip:(.*)", "general_protection"),
    (r"WARNING:\s+(.+)", "kernel_warning"),
    (r"NULL pointer dereference", "null_deref"),
]

STACK_PATTERN = re.compile(
    r'\[\s*<([0-9a-f]+)>\s*\]\s*(\S+)\+0x([0-9a-f]+)(?:/(\S+))?'
)
REG_PATTERN = re.compile(
    r'(?:RAX|RBX|RCX|RDX|RSI|RDI|RBP|RSP|R8|R9|R10|R11|R12|R13|R14|R15'
    r'|RIP|CS|EFLAGS|CR2)\s*[=:]\s*([0-9a-f]+)',
    re.IGNORECASE,
)


def compute_stack_hash(stack_trace: list) -> str:
    """计算栈回溯的去重哈希（忽略地址偏移，只保留模块+符号）"""
    key_parts = []
    for frame in stack_trace:
        module = frame.get("module", "").split("/")[-1]
        symbol = frame.get("symbol", "")
        key_parts.append(f"{module}:{symbol}")
    return hashlib.sha256("|".join(key_parts).encode()).hexdigest()[:16]


def extract_stack_trace(context: str) -> list:
    """从日志上下文中提取栈帧"""
    frames = []
    for match in STACK_PATTERN.finditer(context):
        frames.append({
            "module": match.group(4) or "vmlinux",
            "symbol": match.group(2),
            "offset": f"0x{match.group(3)}",
        })
    return frames[:20]


def extract_registers(context: str) -> dict:
    """从日志上下文中提取寄存器"""
    regs = {}
    for match in REG_PATTERN.finditer(context):
        key = match.group(0).split("=")[0].strip()
        if "=" in match.group(0):
            key = match.group(0).split("=")[0].strip()
        else:
            key = match.group(0).split(":")[0].strip()
        regs[key] = match.group(1)
    return regs


def parse_crash_log(log_content: str) -> list:
    """解析崩溃日志，返回结构化崩溃列表"""
    crashes = []
    for pattern, crash_type in CRASH_PATTERNS:
        for match in re.finditer(pattern, log_content, re.IGNORECASE):
            start = max(0, match.start() - 500)
            end = min(len(log_content), match.end() + 2000)
            context = log_content[start:end]

            stack_trace = extract_stack_trace(context)
            registers = extract_registers(context)

            crashes.append({
                "crash_type": match.group(1) if match.lastindex else crash_type,
                "stack_trace": stack_trace,
                "stack_hash": compute_stack_hash(stack_trace),
                "registers": registers,
                "crash_address": _extract_crash_address(context),
            })
    return crashes


def _extract_crash_address(context: str) -> str:
    """提取崩溃地址"""
    patterns = [
        r'RIP:\s*\d+:(\S+)',
        r'PC is at\s+(\S+)',
        r'ip=([0-9a-f]+)',
    ]
    for pat in patterns:
        match = re.search(pat, context, re.IGNORECASE)
        if match:
            return match.group(1)
    return ""


def collect_reproducer(crash_dir: str, crash_id: str) -> str | None:
    """收集 reproducer 文件（syzkaller 的 repro.prog 或 log 文件）"""
    repro_candidates = ["repro.prog", "repro.cprog", "repro"]
    for name in repro_candidates:
        path = os.path.join(crash_dir, crash_id, name)
        if os.path.isfile(path):
            try:
                with open(path, "r", errors="ignore") as f:
                    return f.read()[:4096]  # 限制大小
            except Exception:
                pass
    return None


def report_to_harness(crash_data: dict, max_retries: int = 3) -> bool:
    """向 Harness 上报崩溃，带重试逻辑"""
    for attempt in range(max_retries):
        try:
            resp = requests.post(
                f"{HARNESS_URL}/api/crashes/ingest",
                json=crash_data,
                timeout=10,
            )
            if resp.status_code in (200, 201):
                return True
        except requests.RequestException:
            pass
        # 指数退避
        if attempt < max_retries - 1:
            time.sleep(2 ** attempt)
    return False


def scan_crash_dir(crash_dir: str, seen_ids: set) -> list:
    """扫描崩溃目录，返回新崩溃事件列表"""
    events = []
    if not os.path.isdir(crash_dir):
        return events

    for crash_id in os.listdir(crash_dir):
        if crash_id in seen_ids:
            continue

        crash_path = os.path.join(crash_dir, crash_id)
        if not os.path.isdir(crash_path):
            continue

        # 读取 description
        desc_file = os.path.join(crash_path, "description")
        description = ""
        if os.path.isfile(desc_file):
            with open(desc_file, "r", errors="ignore") as f:
                description = f.read().strip()

        # 读取完整日志用于解析
        log_content = description
        for log_name in ["log", "tag", "output"]:
            log_path = os.path.join(crash_path, log_name)
            if os.path.isfile(log_path):
                with open(log_path, "r", errors="ignore") as f:
                    log_content = f.read()
                break

        # 解析崩溃
        parsed = parse_crash_log(log_content)
        if parsed:
            crash_info = parsed[0]
        else:
            crash_info = {
                "crash_type": description.split(":")[0] if ":" in description else "unknown",
                "stack_trace": [],
                "stack_hash": "",
                "registers": {},
                "crash_address": "",
            }

        # 收集 reproducer
        reproducer = collect_reproducer(crash_dir, crash_id)

        event = {
            "crash_id": hashlib.sha256(
                f"{VM_ID}:{crash_id}:{time.time()}".encode()
            ).hexdigest()[:16],
            "vm_id": VM_ID,
            "target_os": TARGET_OS,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "crash_type": crash_info["crash_type"],
            "stack_trace": crash_info["stack_trace"],
            "stack_hash": crash_info["stack_hash"],
            "registers": crash_info["registers"],
            "crash_address": crash_info["crash_address"],
            "severity": _estimate_severity(crash_info["crash_type"]),
        }
        if reproducer:
            event["reproducer"] = reproducer

        events.append(event)
        seen_ids.add(crash_id)

    return events


def _estimate_severity(crash_type: str) -> str:
    """基于崩溃类型粗略估计严重程度"""
    high = ["use-after-free", "out-of-bounds", "double-free", "memory_corruption"]
    medium = ["kernel_panic", "general_protection", "null_deref"]
    ct = crash_type.lower()
    if any(t in ct for t in high):
        return "high"
    if any(t in ct for t in medium):
        return "medium"
    return "low"


def main():
    """Agent 主循环"""
    print(f"[Agent] Started. VM={VM_ID}, Harness={HARNESS_URL}, CrashDir={CRASH_DIR}")
    seen_ids: set[str] = set()

    while True:
        try:
            events = scan_crash_dir(CRASH_DIR, seen_ids)
            for event in events:
                success = report_to_harness(event)
                if success:
                    print(f"[Agent] Reported crash: {event['crash_type']}")
                else:
                    print(f"[Agent] Failed to report crash: {event['crash_type']}", file=sys.stderr)
        except Exception as e:
            print(f"[Agent] Error: {e}", file=sys.stderr)

        time.sleep(POLL_INTERVAL)


if __name__ == "__main__":
    main()
