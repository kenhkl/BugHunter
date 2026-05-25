"""崩溃 PoC 自动生成器 (Phase 3)

基于崩溃分析结果自动生成触发漏洞的 Proof-of-Concept 代码。
支持: 内核 PoC (syzkaller style)、用户态 PoC (C/Python)。
"""
import json
import os
import re
import time
from typing import Optional
from dataclasses import dataclass, field
from enum import Enum
from app.core.config import get_settings

settings = get_settings()


class PoCType(str, Enum):
    """PoC 类型"""
    SYZKALLER = "syzkaller"      # syzkaller repro 格式
    C_SOURCE = "c_source"        # C 语言 PoC
    PYTHON = "python"            # Python PoC script
    SHELLCODE = "shellcode"      # Shellcode


class PoCTarget(str, Enum):
    """PoC 目标平台"""
    LINUX_KERNEL = "linux_kernel"
    WINDOWS_KERNEL = "windows_kernel"
    USERSPACE_LINUX = "userspace_linux"
    USERSPACE_WINDOWS = "userspace_windows"


@dataclass
class PoCResult:
    """PoC 生成结果"""
    poc_id: str
    poc_type: PoCType
    target: PoCTarget
    code: str
    description: str
    crash_type: str
    trigger_function: str
    confidence: float = 0.0
    compile_flags: str = ""
    run_instructions: str = ""
    limitations: list[str] = field(default_factory=list)


class PoCGenerator:
    """PoC 自动生成器

    策略:
    1. 根据崩溃类型选择 PoC 模板
    2. 利用 angr 求解的输入构建触发逻辑
    3. 利用 Ghidra 反编译结果理解函数签名
    4. LLM 辅生生成完整 PoC 代码
    """

    def __init__(self):
        self.client = None
        self._init_client()

    def _init_client(self):
        if settings.openai_api_key:
            try:
                from openai import OpenAI
                self.client = OpenAI(api_key=settings.openai_api_key)
            except Exception:
                self.client = None

    def generate(self, crash: dict, analysis: dict = None,
                 decompiled: str = None, poc_type: PoCType = PoCType.C_SOURCE) -> PoCResult:
        """生成 PoC 代码"""
        crash_type = crash.get("crash_type", "unknown")
        crash_addr = crash.get("crash_address", "")
        stack = crash.get("stack_trace", [])
        trigger_func = stack[0].get("symbol", "") if stack else ""

        # 确定目标平台
        target_os = crash.get("target_os", "linux")
        target = PoCTarget.LINUX_KERNEL if "linux" in target_os.lower() else PoCTarget.USERSPACE_LINUX

        if self.client:
            return self._generate_with_llm(
                crash, analysis, decompiled, poc_type, target, trigger_func
            )
        else:
            return self._generate_template(
                crash, analysis, poc_type, target, trigger_func
            )

    def _generate_with_llm(self, crash: dict, analysis: dict, decompiled: str,
                           poc_type: PoCType, target: PoCTarget,
                           trigger_func: str) -> PoCResult:
        """使用 LLM 生成 PoC"""
        crash_type = crash.get("crash_type", "unknown")
        crash_addr = crash.get("crash_address", "")
        stack = crash.get("stack_trace", [])
        stack_str = "\n".join(
            f"  #{i} {f.get('symbol', '?')} [{f.get('module', '?')}+{f.get('offset', '?')}]"
            for i, f in enumerate(stack[:8])
        )
        registers = crash.get("registers", {})
        vuln_type = analysis.get("vulnerability_type", crash_type) if analysis else crash_type

        code_format = {
            PoCType.C_SOURCE: "C source code with syscalls",
            PoCType.SYZKALLER: "syzkaller repro format (syz-execprog)",
            PoCType.PYTHON: "Python script using ctypes",
        }.get(poc_type, "C source code")

        prompt = f"""You are a Linux kernel exploit developer. Generate a Proof-of-Concept that triggers
the following vulnerability. The PoC should reliably crash the system.

Vulnerability Type: {vuln_type}
Crash Type: {crash_type}
Crash Address: {crash_addr}
Trigger Function: {trigger_func}
Target: {target.value}

Stack Trace:
{stack_str}

Registers: {json.dumps(registers)}

{f"Decompiled Code Context:\n{decompiled[:2000]}" if decompiled else ""}
{f"LLM Analysis: {json.dumps(analysis)[:1000]}" if analysis else ""}

Generate {code_format} that:
1. Opens the necessary device/files
2. Sets up the required state
3. Triggers the vulnerability condition
4. Is minimal and focused

Respond in JSON:
{{
  "code": "the PoC code",
  "description": "what the PoC does step by step",
  "compile_flags": "gcc flags if applicable",
  "run_instructions": "how to run the PoC",
  "confidence": 0-100,
  "limitations": ["limitations or assumptions"]
}}"""

        try:
            response = self.client.chat.completions.create(
                model=settings.openai_model,
                messages=[{"role": "user", "content": prompt}],
                temperature=0.3,
                max_tokens=4096,
            )
            result = json.loads(response.choices[0].message.content)

            import hashlib
            poc_id = hashlib.sha256(
                f"poc:{crash.get('crash_id', '')}:{time.time()}".encode()
            ).hexdigest()[:12]

            return PoCResult(
                poc_id=poc_id,
                poc_type=poc_type,
                target=target,
                code=result.get("code", ""),
                description=result.get("description", ""),
                crash_type=crash_type,
                trigger_function=trigger_func,
                confidence=float(result.get("confidence", 50)),
                compile_flags=result.get("compile_flags", ""),
                run_instructions=result.get("run_instructions", ""),
                limitations=result.get("limitations", []),
            )
        except Exception:
            return self._generate_template(crash, None, poc_type, target, trigger_func)

    def _generate_template(self, crash: dict, analysis: dict,
                           poc_type: PoCType, target: PoCTarget,
                           trigger_func: str) -> PoCResult:
        """模板化 PoC 生成（LLM 不可用时）"""
        crash_type = crash.get("crash_type", "unknown").lower()
        crash_addr = crash.get("crash_address", "")
        stack = crash.get("stack_trace", [])
        syscall = self._infer_syscall(stack)

        import hashlib
        poc_id = hashlib.sha256(
            f"poc_tpl:{crash.get('crash_id', '')}:{time.time()}".encode()
        ).hexdigest()[:12]

        if poc_type == PoCType.SYZKALLER:
            code = self._template_syzkaller(crash_type, syscall, trigger_func)
        elif poc_type == PoCType.PYTHON:
            code = self._template_python(crash_type, syscall, trigger_func)
        else:
            code = self._template_c(crash_type, syscall, trigger_func, crash_addr)

        return PoCResult(
            poc_id=poc_id,
            poc_type=poc_type,
            target=target,
            code=code,
            description=f"Template PoC for {crash_type} in {trigger_func}",
            crash_type=crash_type,
            trigger_function=trigger_func,
            confidence=30.0,
            compile_flags="-static -o poc" if poc_type == PoCType.C_SOURCE else "",
            run_instructions="./poc" if poc_type == PoCType.C_SOURCE else "python3 poc.py",
            limitations=["Template-based, may need manual adjustment", "LLM not available for fine-tuning"],
        )

    def _infer_syscall(self, stack: list[dict]) -> str:
        """从栈回溯推断相关 syscall"""
        if not stack:
            return "ioctl"
        symbols = " ".join(f.get("symbol", "") for f in stack[:5]).lower()
        syscall_hints = {
            "open": "openat", "read": "read", "write": "write",
            "mmap": "mmap", "ioctl": "ioctl", "socket": "socket",
            "send": "sendmsg", "recv": "recvmsg",
            "connect": "connect", "bind": "bind",
            "setsockopt": "setsockopt", "getsockopt": "getsockopt",
        }
        for hint, sc in syscall_hints.items():
            if hint in symbols:
                return sc
        return "ioctl"

    def _template_syzkaller(self, crash_type: str, syscall: str, func: str) -> str:
        return f"""# BugHunter Auto-generated syzkaller repro
# Crash: {crash_type} in {func}
# Auto-generated PoC - manual verification required

open$proc(&(0x7f0000000000)='/proc/self/oom_score\\x00', 0x0, 0x0)
mmap$IOR(&(0x7f0000000000), 0x1000, 0x3, 0x32, 0xffffffffffffffff, 0x0)
{syscall}$trigger(0xffffffffffffffff, 0x0, 0x0, 0x0, 0x0, 0x0)
"""

    def _template_c(self, crash_type: str, syscall: str, func: str, addr: str) -> str:
        return f"""/*
 * BugHunter Auto-generated PoC
 * Crash: {crash_type} in {func}
 * Crash Address: {addr}
 * Auto-generated - manual verification required
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>

int main(int argc, char *argv[]) {{
    printf("[*] BugHunter PoC - {crash_type}\\n");
    printf("[*] Trigger: {func}\\n");

    /* Step 1: Open target resource */
    int fd = open("/dev/trigger", O_RDWR);
    if (fd < 0) {{
        perror("[!] open");
        printf("[*] Try: open /proc/self or relevant device\\n");
        return 1;
    }}

    /* Step 2: Setup corrupted state */
    void *buf = mmap(NULL, 0x1000, PROT_READ|PROT_WRITE,
                     MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    if (buf == MAP_FAILED) {{
        perror("[!] mmap");
        close(fd);
        return 1;
    }}
    memset(buf, 0x41, 0x1000);

    /* Step 3: Trigger the vulnerability */
    printf("[*] Triggering {crash_type}...\\n");
    syscall(__NR_{syscall}, fd, 0, buf, 0x1000, 0, 0);

    /* Cleanup */
    munmap(buf, 0x1000);
    close(fd);
    printf("[*] Done\\n");
    return 0;
}}
"""

    def _template_python(self, crash_type: str, syscall: str, func: str) -> str:
        return f"""#!/usr/bin/env python3
\"\"\"
BugHunter Auto-generated PoC (Python)
Crash: {crash_type} in {func}
Auto-generated - manual verification required
\"\"\"
import os
import sys
import ctypes
import mmap

def main():
    print(f"[*] BugHunter PoC - {crash_type}")
    print(f"[*] Trigger: {func}")

    # Step 1: Open target resource
    try:
        fd = os.open("/dev/trigger", os.O_RDWR)
    except OSError as e:
        print(f"[!] Cannot open target: {{e}}")
        print("[*] Try opening relevant device or /proc entry")
        return 1

    # Step 2: Setup corrupted state
    buf = mmap.mmap(-1, 0x1000, mmap.MAP_PRIVATE)
    buf.write(b"\\x41" * 0x1000)

    # Step 3: Trigger vulnerability
    print("[*] Triggering...")
    try:
        libc = ctypes.CDLL("libc.so.6")
        libc.syscall(0, fd, 0, 0, 0, 0, 0)  # Adjust syscall number
    except Exception as e:
        print(f"[!] Trigger failed: {{e}}")

    os.close(fd)
    print("[*] Done")
    return 0

if __name__ == "__main__":
    sys.exit(main())
"""

    def generate_from_angr(self, crash: dict, angr_input: bytes,
                           poc_type: PoCType = PoCType.C_SOURCE) -> PoCResult:
        """基于 angr 求解输入生成 PoC"""
        import hashlib
        poc_id = hashlib.sha256(
            f"poc_angr:{crash.get('crash_id', '')}:{time.time()}".encode()
        ).hexdigest()[:12]

        crash_type = crash.get("crash_type", "unknown")
        stack = crash.get("stack_trace", [])
        trigger_func = stack[0].get("symbol", "") if stack else ""

        hex_input = angr_input.hex() if angr_input else ""

        code = f"""/*
 * BugHunter PoC - angr-assisted generation
 * Crash: {crash_type} in {trigger_func}
 * Trigger input (hex): {hex_input[:64]}
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>

static const unsigned char trigger_data[] = {{
    {", ".join(f"0x{b:02x}" for b in angr_input[:64])}
}};

int main(void) {{
    printf("[*] BugHunter angr-assisted PoC\\n");

    int fd = open("/dev/trigger", O_RDWR);
    if (fd < 0) {{
        perror("open");
        return 1;
    }}

    write(fd, trigger_data, sizeof(trigger_data));
    close(fd);
    return 0;
}}
"""

        return PoCResult(
            poc_id=poc_id,
            poc_type=poc_type,
            target=PoCTarget.LINUX_KERNEL,
            code=code,
            description=f"angr-assisted PoC for {crash_type}",
            crash_type=crash_type,
            trigger_function=trigger_func,
            confidence=70.0,
            compile_flags="-static -o poc_angr",
            run_instructions="./poc_angr",
        )

    def export_poc(self, result: PoCResult, output_path: str) -> dict:
        """导出 PoC 到文件"""
        try:
            os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
            ext = {
                PoCType.C_SOURCE: ".c",
                PoCType.PYTHON: ".py",
                PoCType.SYZKALLER: ".txt",
                PoCType.SHELLCODE: ".bin",
            }.get(result.poc_type, ".txt")

            filepath = output_path if output_path.endswith(ext) else output_path + ext
            with open(filepath, "w") as f:
                f.write(result.code)

            return {"success": True, "path": filepath, "size": len(result.code)}
        except Exception as e:
            return {"success": False, "error": str(e)}


# 全局单例
poc_generator = PoCGenerator()
