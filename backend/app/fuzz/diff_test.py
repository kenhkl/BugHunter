"""差分测试模块 (Phase 2)

跨 OS 版本行为对比，用于发现回归漏洞和行为差异。
策略: 在多个 OS 版本上执行相同的 syscall 序列，对比输出/返回值/崩溃行为。
"""
import os
import json
import hashlib
import time
import subprocess
from datetime import datetime
from typing import Optional
from dataclasses import dataclass, field
from enum import Enum
from app.core.config import get_settings

settings = get_settings()


class DiffSeverity(str, Enum):
    """差异严重程度"""
    INFO = "info"           # 行为差异但无安全影响
    LOW = "low"             # 轻微差异
    MEDIUM = "medium"       # 明显行为差异，可能有安全影响
    HIGH = "high"           # 一个版本崩溃另一个不崩溃
    CRITICAL = "critical"   # 一个版本可利用另一个不可利用


@dataclass
class DiffTarget:
    """差分测试目标"""
    name: str               # 目标名称，如 "linux_5.15"
    binary_path: str        # 内核或程序路径
    vm_id: str = ""         # VM ID（用于内核差分）
    kernel_version: str = ""
    env_vars: dict[str, str] = field(default_factory=dict)


@dataclass
class TestCase:
    """单个差分测试用例"""
    test_id: str
    syscall: str
    args: list
    input_data: bytes = b""
    expected_behavior: str = ""


@dataclass
class DiffResult:
    """差分测试结果"""
    test_id: str
    target_a: str
    target_b: str
    severity: DiffSeverity
    description: str
    details: dict = field(default_factory=dict)
    timestamp: str = ""

    def __post_init__(self):
        if not self.timestamp:
            self.timestamp = datetime.utcnow().isoformat()


class DifferentialTester:
    """差分测试引擎

    核心流程:
    1. 在两个目标上执行相同的测试用例
    2. 收集输出、返回值、崩溃信息
    3. 对比行为差异
    4. 分类差异严重程度
    """

    def __init__(self):
        self.results: list[DiffResult] = []
        self._test_cases: dict[str, list[TestCase]] = {}

    def add_test_cases(self, suite_name: str, cases: list[TestCase]):
        """添加测试用例集"""
        self._test_cases[suite_name] = cases

    def generate_syscall_tests(self, syscalls: list[str]) -> list[TestCase]:
        """为指定 syscall 列表生成基础差分测试用例"""
        cases = []
        for i, sc in enumerate(syscalls):
            # 正常用例
            cases.append(TestCase(
                test_id=f"normal_{i}",
                syscall=sc,
                args=[0, 0, 0, 0, 0, 0],
                expected_behavior="success",
            ))
            # 边界值用例
            cases.append(TestCase(
                test_id=f"boundary_{i}",
                syscall=sc,
                args=[0xFFFFFFFFFFFFFFFF, 0, 0, 0, 0, 0],
                expected_behavior="error_or_success",
            ))
            # 空指针用例
            cases.append(TestCase(
                test_id=f"null_ptr_{i}",
                syscall=sc,
                args=[0, 0, 0, 0, 0, 0],
                input_data=b"\x00" * 4096,
                expected_behavior="error",
            ))
        return cases

    def run_single_test(self, target: DiffTarget, test: TestCase) -> dict:
        """在单个目标上执行测试用例"""
        # 通过 VM agent 或直接执行
        if target.vm_id:
            return self._run_on_vm(target, test)
        else:
            return self._run_direct(target, test)

    def _run_on_vm(self, target: DiffTarget, test: TestCase) -> dict:
        """在 VM 上执行测试（通过 agent）"""
        # 构建测试脚本
        script = self._build_test_script(test)

        # 通过 SSH 执行（简化实现）
        try:
            result = subprocess.run(
                [
                    "ssh", "-o", "StrictHostKeyChecking=no",
                    f"root@{target.vm_id}",
                    script,
                ],
                capture_output=True, text=True, timeout=30,
            )
            return {
                "success": True,
                "returncode": result.returncode,
                "stdout": result.stdout[:4096],
                "stderr": result.stderr[:4096],
                "crashed": False,
            }
        except subprocess.TimeoutExpired:
            return {"success": False, "error": "timeout", "crashed": False}
        except Exception as e:
            return {"success": False, "error": str(e), "crashed": False}

    def _run_direct(self, target: DiffTarget, test: TestCase) -> dict:
        """直接执行测试程序"""
        try:
            result = subprocess.run(
                [target.binary_path, test.syscall] + [str(a) for a in test.args],
                input=test.input_data,
                capture_output=True,
                timeout=10,
                env={**os.environ, **target.env_vars},
            )
            return {
                "success": True,
                "returncode": result.returncode,
                "stdout": result.stdout[:4096],
                "stderr": result.stderr[:4096],
                "crashed": result.returncode < 0,
                "signal": -result.returncode if result.returncode < 0 else None,
            }
        except subprocess.TimeoutExpired:
            return {"success": False, "error": "timeout", "crashed": False}
        except Exception as e:
            return {"success": False, "error": str(e), "crashed": False}

    def _build_test_script(self, test: TestCase) -> str:
        """构建测试执行脚本"""
        args_str = " ".join(str(a) for a in test.args)
        return f"""#!/bin/bash
set -e
echo "TEST_ID={test.test_id}"
echo "SYSCALL={test.syscall}"
# 使用 strace 捕获 syscall 返回值
timeout 5 strace -e trace={test.syscall} -o /tmp/trace.log {test.syscall} {args_str} 2>&1 || true
cat /tmp/trace.log 2>/dev/null || true
echo "EXIT_CODE=$?"
"""

    def compare(self, target_a: DiffTarget, target_b: DiffTarget,
                test_cases: list[TestCase]) -> list[DiffResult]:
        """执行差分对比测试"""
        results = []

        for test in test_cases:
            result_a = self.run_single_test(target_a, test)
            result_b = self.run_single_test(target_b, test)

            diff = self._analyze_difference(test, target_a, target_b, result_a, result_b)
            if diff:
                results.append(diff)
                self.results.append(diff)

        return results

    def _analyze_difference(
        self,
        test: TestCase,
        target_a: DiffTarget,
        target_b: DiffTarget,
        result_a: dict,
        result_b: dict,
    ) -> Optional[DiffResult]:
        """分析两个目标的执行结果差异"""

        # 检查崩溃差异（最严重）
        crashed_a = result_a.get("crashed", False)
        crashed_b = result_b.get("crashed", False)

        if crashed_a and not crashed_b:
            return DiffResult(
                test_id=test.test_id,
                target_a=target_a.name,
                target_b=target_b.name,
                severity=DiffSeverity.HIGH,
                description=f"Target A crashes on {test.syscall}, target B does not",
                details={
                    "signal_a": result_a.get("signal"),
                    "returncode_b": result_b.get("returncode"),
                },
            )

        if crashed_b and not crashed_a:
            return DiffResult(
                test_id=test.test_id,
                target_a=target_a.name,
                target_b=target_b.name,
                severity=DiffSeverity.HIGH,
                description=f"Target B crashes on {test.syscall}, target A does not",
                details={
                    "returncode_a": result_a.get("returncode"),
                    "signal_b": result_b.get("signal"),
                },
            )

        # 两者都崩溃但信号不同
        if crashed_a and crashed_b:
            sig_a = result_a.get("signal")
            sig_b = result_b.get("signal")
            if sig_a != sig_b:
                return DiffResult(
                    test_id=test.test_id,
                    target_a=target_a.name,
                    target_b=target_b.name,
                    severity=DiffSeverity.MEDIUM,
                    description=f"Different crash signals on {test.syscall}: {sig_a} vs {sig_b}",
                    details={"signal_a": sig_a, "signal_b": sig_b},
                )
            return None

        # 返回值差异
        rc_a = result_a.get("returncode")
        rc_b = result_b.get("returncode")
        if rc_a is not None and rc_b is not None and rc_a != rc_b:
            # errno 差异可能是安全相关的
            return DiffResult(
                test_id=test.test_id,
                target_a=target_a.name,
                target_b=target_b.name,
                severity=DiffSeverity.LOW,
                description=f"Different return codes on {test.syscall}: {rc_a} vs {rc_b}",
                details={"returncode_a": rc_a, "returncode_b": rc_b},
            )

        # 输出差异
        stdout_a = result_a.get("stdout", "")
        stdout_b = result_b.get("stdout", "")
        if stdout_a != stdout_b:
            hash_a = hashlib.sha256(stdout_a.encode()).hexdigest()[:8]
            hash_b = hashlib.sha256(stdout_b.encode()).hexdigest()[:8]
            return DiffResult(
                test_id=test.test_id,
                target_a=target_a.name,
                target_b=target_b.name,
                severity=DiffSeverity.INFO,
                description=f"Different stdout on {test.syscall}",
                details={"stdout_hash_a": hash_a, "stdout_hash_b": hash_b},
            )

        return None

    def run_batch(self, target_a: DiffTarget, target_b: DiffTarget,
                  suite_name: str = "default") -> dict:
        """批量运行差分测试"""
        cases = self._test_cases.get(suite_name, [])
        if not cases:
            return {"success": False, "error": f"No test suite '{suite_name}' found"}

        start = time.time()
        diffs = self.compare(target_a, target_b, cases)
        elapsed = time.time() - start

        severity_counts = {}
        for d in diffs:
            severity_counts[d.severity.value] = severity_counts.get(d.severity.value, 0) + 1

        return {
            "success": True,
            "total_tests": len(cases),
            "differences_found": len(diffs),
            "severity_counts": severity_counts,
            "elapsed_seconds": round(elapsed, 2),
            "results": [
                {
                    "test_id": d.test_id,
                    "severity": d.severity.value,
                    "description": d.description,
                    "details": d.details,
                }
                for d in diffs
            ],
        }

    def get_results(self, severity: DiffSeverity = None) -> list[dict]:
        """获取差分测试结果"""
        results = self.results
        if severity:
            results = [r for r in results if r.severity == severity]

        return [
            {
                "test_id": r.test_id,
                "target_a": r.target_a,
                "target_b": r.target_b,
                "severity": r.severity.value,
                "description": r.description,
                "details": r.details,
                "timestamp": r.timestamp,
            }
            for r in results
        ]

    def clear_results(self):
        """清空结果"""
        self.results.clear()


# 全局单例
diff_tester = DifferentialTester()
