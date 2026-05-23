"""VM 内 Agent - 崩溃收集与上报"""
import json
import hashlib
import subprocess
import time
import os
import socket
from datetime import datetime

# 注册栈帧过滤列表（内核模块）
TRUSTED_MODULES = ["vmlinux", "kernel", "ntoskrnl.exe", "xnu", ".ko"]

def compute_stack_hash(stack_trace):
    """计算栈回溯的去重哈希（忽略地址偏移，只保留模块+符号）"""
    key_parts = []
    for frame in stack_trace:
        module = frame.get("module", "").split("/")[-1]
        symbol = frame.get("symbol", "")
        key_parts.append(f"{module}:{symbol}")
    return hashlib.sha256("|".join(key_parts).encode()).hexdigest()[:16]

def parse_crash_log(log_path):
    """解析 syzkaller/AFL++ 崩溃日志"""
    crashes = []
    try:
        with open(log_path, "r") as f:
            raw = f.read()
        # 简化解析: 按标题行分割崩溃
        import re
        titles = re.findall(r"title:\s*(.+)", raw)
        crashes.extend(titles)
    except FileNotFoundError:
        pass
    return crashes

async def report_to_harness(harness_url, crash_data):
    """向 Harness 上报崩溃"""
    import aiohttp
    async with aiohttp.ClientSession() as session:
        async with session.post(
            f"{harness_url}/api/crashes/ingest",
            json=crash_data,
            timeout=10,
        ) as resp:
            return resp.status == 201

def main():
    """Agent 主循环"""
    harness_url = os.getenv("HARNESS_URL", "http://localhost:8000")
    crash_dir = os.getenv("CRASH_DIR", "./crashes")
    poll_interval = int(os.getenv("POLL_INTERVAL", "5"))
    vm_id = os.getenv("VM_ID", socket.gethostname())

    print(f"[Agent] Started. VM={vm_id}, Harness={harness_url}")
    while True:
        # 扫描崩溃目录
        for fname in os.listdir(crash_dir):
            fpath = os.path.join(crash_dir, fname)
            if not os.path.isfile(fpath):
                continue
            crashes = parse_crash_log(fpath)
            for title in crashes:
                event = {
                    "crash_id": hashlib.sha256(
                        f"{vm_id}:{title}:{time.time()}".encode()
                    ).hexdigest()[:16],
                    "vm_id": vm_id,
                    "target_os": os.getenv("TARGET_OS", "linux_6.1"),
                    "timestamp": datetime.utcnow().isoformat(),
                    "crash_type": title.split(":")[0] if ":" in title else "unknown",
                    "stack_trace": [],
                    "stack_hash": "",
                    "registers": {},
                    "severity": "medium",
                }
                # 异步上报
                import asyncio
                loop = asyncio.new_event_loop()
                loop.run_until_complete(report_to_harness(harness_url, event))
                loop.close()
            os.rename(fpath, fpath + ".processed")
        time.sleep(poll_interval)

if __name__ == "__main__":
    main()
