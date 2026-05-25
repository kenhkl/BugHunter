"""Ghidra Headless 反编译管线 (Phase 3)

自动化反编译崩溃相关二进制，由 LLM 将反编译结果转化为根因分析。
参考: https://ghidra-sre.org/
"""
import os
import subprocess
import json
import time
import tempfile
import hashlib
from typing import Optional
from dataclasses import dataclass, field
from app.core.config import get_settings

settings = get_settings()


@dataclass
class GhidraConfig:
    """Ghidra 分析配置"""
    target_binary: str
    arch: str = ""                      # 自动检测
    output_dir: str = ""                # 输出目录
    analysis_timeout: int = 300         # 分析超时秒数
    decompile_functions: list[str] = field(default_factory=list)  # 指定反编译函数
    max_functions: int = 50             # 最大反编译函数数
    script_name: str = ""               # 自定义分析脚本
    include_symbols: bool = True
    include_xrefs: bool = True


@dataclass
class DecompiledFunction:
    """反编译函数结果"""
    name: str
    address: str
    decompiled_code: str
    signature: str = ""
    calling_convention: str = ""
    parameters: list[dict] = field(default_factory=list)
    local_variables: list[dict] = field(default_factory=list)
    xrefs_to: list[str] = field(default_factory=list)
    xrefs_from: list[str] = field(default_factory=list)
    is_thunk: bool = False
    is_external: bool = False


class GhidraHeadless:
    """Ghidra Headless (analyzeHeadless) 管理器

    核心职责:
    1. 管理 Ghidra Headless 分析进程
    2. 执行自动化反编译
    3. 解析反编译结果
    4. 与 LLM 集成进行根因分析
    """

    DEFAULT_INSTALL_PATH = "/opt/ghidra"
    SCRIPTS_DIR_NAME = "ghidra_scripts"

    def __init__(self, install_path: str = None):
        self.install_path = install_path or getattr(
            settings, "ghidra_path", self.DEFAULT_INSTALL_PATH
        )
        self.analyze_headless = os.path.join(
            self.install_path, "support", "analyzeHeadless"
        )
        self.scripts_dir = getattr(
            settings, "ghidra_scripts_dir",
            os.path.join(os.path.dirname(__file__), "..", "..", "scripts", self.SCRIPTS_DIR_NAME)
        )
        self._results: dict[str, dict] = {}
        self._processes: dict[str, subprocess.Popen] = {}

    def is_available(self) -> bool:
        """检查 Ghidra 是否可用"""
        return os.path.isfile(self.analyze_headless) and os.access(self.analyze_headless, os.X_OK)

    def get_version(self) -> Optional[str]:
        """获取 Ghidra 版本"""
        version_file = os.path.join(self.install_path, "Ghidra", "application.properties")
        if os.path.isfile(version_file):
            try:
                with open(version_file) as f:
                    for line in f:
                        if line.startswith("application.version="):
                            return line.split("=", 1)[1].strip()
            except Exception:
                pass
        return None

    def _build_command(self, config: GhidraConfig, project_dir: str,
                       script_path: str = None) -> list[str]:
        """构建 analyzeHeadless 命令"""
        cmd = [
            self.analyze_headless,
            project_dir,
            f"bh_{hashlib.md5(config.target_binary.encode()).hexdigest()[:8]}",
            "-import", config.target_binary,
            "-deleteProject",
            "-postScript", script_path or self._get_decompile_script(),
            "-scriptPath", self.scripts_dir,
        ]

        if config.arch:
            cmd.extend(["-processor", self._arch_to_ghidra(config.arch)])

        return cmd

    def _arch_to_ghidra(self, arch: str) -> str:
        """转换架构名到 Ghidra 处理器 ID"""
        mapping = {
            "x86_64": "x86:LE:64:default",
            "x86": "x86:LE:32:default",
            "aarch64": "AARCH64:LE:64:v8A",
            "arm": "ARM:LE:32:v8",
            "mips": "MIPS:LE:32:default",
            "mips64": "MIPS:LE:64:64-32addr",
        }
        return mapping.get(arch, arch)

    def _get_decompile_script(self) -> str:
        """获取反编译脚本路径"""
        script = os.path.join(self.scripts_dir, "DecompileAll.java")
        if os.path.isfile(script):
            return script
        return self._create_decompile_script()

    def _create_decompile_script(self) -> str:
        """创建默认反编译脚本"""
        os.makedirs(self.scripts_dir, exist_ok=True)
        script_path = os.path.join(self.scripts_dir, "DecompileAll.java")

        script_content = r'''
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.pcode.HighFunction;
import java.io.FileWriter;
import java.io.PrintWriter;
import java.util.Iterator;

public class DecompileAll extends GhidraScript {
    @Override
    public void run() throws Exception {
        String outputDir = System.getProperty("user.dir");
        String outputFile = outputDir + "/decompiled.json";

        DecompInterface decompiler = new DecompInterface();
        decompiler.openProgram(currentProgram);

        FunctionManager funcMgr = currentProgram.getFunctionManager();
        Iterator<Function> funcs = funcMgr.getFunctions(true);

        PrintWriter writer = new PrintWriter(new FileWriter(outputFile));
        writer.println("[");

        int count = 0;
        int maxFunctions = 50;
        String[] targetFuncs = null;

        // Check for target function names from env
        String targetEnv = System.getenv("GHIDRA_TARGET_FUNCS");
        if (targetEnv != null && !targetEnv.isEmpty()) {
            targetFuncs = targetEnv.split(",");
        }

        while (funcs.hasNext() && count < maxFunctions) {
            Function func = funcs.next();
            if (func.isThunk()) continue;

            // If target functions specified, only decompile those
            if (targetFuncs != null) {
                boolean found = false;
                for (String tf : targetFuncs) {
                    if (func.getName().contains(tf.trim())) {
                        found = true;
                        break;
                    }
                }
                if (!found) continue;
            }

            DecompileResults results = decompiler.decompileFunction(func, 30, monitor);
            if (results != null && results.decompileCompleted()) {
                HighFunction hf = results.getHighFunction();
                String cCode = results.getDecompiledFunction().getC();

                if (count > 0) writer.println(",");
                writer.println("  {");
                writer.println("    \"name\": \"" + func.getName() + "\",");
                writer.println("    \"address\": \"0x" + Long.toHexString(func.getEntryPoint().getOffset()) + "\",");
                writer.println("    \"signature\": \"" + func.getSignature().toString().replace("\"", "\\\"") + "\",");
                writer.println("    \"is_external\": " + func.isExternal() + ",");
                writer.println("    \"num_params\": " + func.getParameterCount() + ",");
                writer.println("    \"decompiled\": " + jsonEscape(cCode));
                writer.print("  }");
                count++;
            }
        }

        writer.println("\n]");
        writer.close();

        decompiler.dispose();
        println("Decompiled " + count + " functions to " + outputFile);
    }

    private String jsonEscape(String s) {
        if (s == null) return "\"\"";
        return "\"" + s.replace("\\", "\\\\")
                       .replace("\"", "\\\"")
                       .replace("\n", "\\n")
                       .replace("\r", "\\r")
                       .replace("\t", "\\t") + "\"";
    }
}
'''
        with open(script_path, "w") as f:
            f.write(script_content)

        return script_path

    def decompile(self, config: GhidraConfig) -> dict:
        """执行反编译分析"""
        if not self.is_available():
            return {"success": False, "error": "Ghidra not installed"}

        if not os.path.isfile(config.target_binary):
            return {"success": False, "error": f"Binary not found: {config.target_binary}"}

        # 准备项目目录
        project_dir = config.output_dir or tempfile.mkdtemp(prefix="ghidra_bh_")
        os.makedirs(project_dir, exist_ok=True)

        script_path = self._get_decompile_script()
        cmd = self._build_command(config, project_dir, script_path)

        env = os.environ.copy()
        env.update(config.env_vars if hasattr(config, 'env_vars') else {})
        if config.decompile_functions:
            env["GHIDRA_TARGET_FUNCS"] = ",".join(config.decompile_functions)

        task_id = hashlib.sha256(
            f"{config.target_binary}:{time.time()}".encode()
        ).hexdigest()[:12]

        start_time = time.time()
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
                preexec_fn=os.setsid,
            )
            self._processes[task_id] = proc

            try:
                stdout, stderr = proc.communicate(timeout=config.analysis_timeout)
            except subprocess.TimeoutExpired:
                os.killpg(os.getpgid(proc.pid), 9)
                return {"success": False, "error": "Analysis timed out"}

            elapsed = time.time() - start_time

            if proc.returncode != 0:
                return {
                    "success": False,
                    "error": f"Ghidra exited with code {proc.returncode}",
                    "stderr": stderr.decode(errors="ignore")[:1000],
                }

            # 解析反编译结果
            output_file = os.path.join(project_dir, "decompiled.json")
            functions = self._parse_output(output_file)

            result = {
                "success": True,
                "task_id": task_id,
                "binary": os.path.basename(config.target_binary),
                "functions_count": len(functions),
                "elapsed_seconds": round(elapsed, 2),
                "output_file": output_file,
                "functions": functions,
            }

            self._results[task_id] = result
            return result

        except FileNotFoundError:
            return {"success": False, "error": "Ghidra analyzeHeadless not found"}
        except Exception as e:
            return {"success": False, "error": str(e)}
        finally:
            self._processes.pop(task_id, None)

    def _parse_output(self, output_file: str) -> list[dict]:
        """解析 Ghidra 反编译输出"""
        if not os.path.isfile(output_file):
            return []

        try:
            with open(output_file) as f:
                data = json.load(f)

            functions = []
            for item in data:
                func = {
                    "name": item.get("name", ""),
                    "address": item.get("address", ""),
                    "signature": item.get("signature", ""),
                    "is_external": item.get("is_external", False),
                    "num_params": item.get("num_params", 0),
                    "decompiled": item.get("decompiled", ""),
                }
                functions.append(func)

            return functions
        except (json.JSONDecodeError, Exception):
            return []

    def decompile_for_crash(self, binary_path: str, crash_addr: str,
                            function_name: str = None) -> dict:
        """为崩溃分析反编译相关函数"""
        config = GhidraConfig(
            target_binary=binary_path,
            decompile_functions=[function_name] if function_name else [],
            max_functions=30,
        )
        return self.decompile(config)

    def get_decompiled_context(self, task_id: str, function_name: str = None) -> str:
        """获取反编译代码上下文（供 LLM 使用）"""
        result = self._results.get(task_id)
        if not result:
            return ""

        functions = result.get("functions", [])
        if function_name:
            functions = [f for f in functions if function_name in f.get("name", "")]

        if not functions:
            return ""

        context_parts = [f"Decompiled code from {result.get('binary', 'binary')}:"]
        for func in functions[:5]:
            name = func.get("name", "unknown")
            code = func.get("decompiled", "")
            sig = func.get("signature", "")
            context_parts.append(f"\n--- Function: {name} ---")
            if sig:
                context_parts.append(f"Signature: {sig}")
            context_parts.append(code[:2000])

        return "\n".join(context_parts)

    def analyze_with_llm(self, task_id: str, crash: dict = None) -> dict:
        """使用 LLM 分析反编译结果"""
        from openai import OpenAI

        result = self._results.get(task_id)
        if not result:
            return {"success": False, "error": "No decompilation result found"}

        client = OpenAI(api_key=settings.openai_api_key) if settings.openai_api_key else None
        if not client:
            return self._fallback_analysis(result)

        functions = result.get("functions", [])
        code_context = "\n\n".join(
            f"// {f['name']} @ {f['address']}\n{f.get('decompiled', '')[:1500]}"
            for f in functions[:10]
        )

        crash_context = ""
        if crash:
            crash_type = crash.get("crash_type", "unknown")
            crash_addr = crash.get("crash_address", "")
            stack = crash.get("stack_trace", [])
            crash_context = f"\nCrash Type: {crash_type}\nCrash Address: {crash_addr}\n"
            if stack:
                crash_context += "Stack: " + " -> ".join(
                    f.get("symbol", "?") for f in stack[:5]
                )

        prompt = f"""You are a binary security analysis expert. Analyze the following decompiled code
and provide a root cause analysis for the crash.

{crash_context}

Decompiled Functions:
{code_context}

Provide analysis in JSON:
{{
  "vulnerable_function": "function_name",
  "vulnerability_type": "UAF/BOF/race/null-deref/...",
  "root_cause": "detailed explanation of the bug",
  "affected_code": "the specific code snippet that is vulnerable",
  "fix_suggestion": "how to fix this vulnerability",
  "confidence": 0-100
}}"""

        try:
            response = client.chat.completions.create(
                model=settings.openai_model,
                messages=[{"role": "user", "content": prompt}],
                temperature=0.2,
                max_tokens=2048,
            )
            analysis = json.loads(response.choices[0].message.content)
            analysis["success"] = True
            analysis["source"] = "llm+ghidra"
            return analysis
        except (json.JSONDecodeError, KeyError, Exception):
            return self._fallback_analysis(result)

    def _fallback_analysis(self, result: dict) -> dict:
        """LLM 不可用时的启发式分析"""
        functions = result.get("functions", [])
        # 选择第一个非外部函数作为可能的漏洞函数
        vuln_func = None
        for f in functions:
            if not f.get("is_external"):
                vuln_func = f
                break

        return {
            "success": True,
            "source": "heuristic",
            "vulnerable_function": vuln_func["name"] if vuln_func else "unknown",
            "vulnerability_type": "unknown",
            "root_cause": "Manual review required - LLM not available",
            "confidence": 20,
        }

    def get_result(self, task_id: str) -> dict:
        """获取分析结果"""
        return self._results.get(task_id, {"success": False, "error": "No result found"})

    def stop(self, task_id: str) -> dict:
        """停止分析进程"""
        proc = self._processes.pop(task_id, None)
        if not proc:
            return {"success": False, "error": "No running process"}
        try:
            os.killpg(os.getpgid(proc.pid), 15)
            proc.wait(timeout=10)
        except Exception:
            pass
        return {"success": True, "task_id": task_id}


# 全局单例
ghidra_headless = GhidraHeadless()
