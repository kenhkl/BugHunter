"""angr 符号执行引擎桥接 (Phase 3)

集成 angr 进行符号执行分析，辅助攻克 Fuzz 无法覆盖的代码分支。
支持: 路径探索、约束求解、崩溃复现验证。
参考: https://angr.io/
"""
import os
import json
import time
import hashlib
from typing import Optional
from dataclasses import dataclass, field
from enum import Enum
from app.core.config import get_settings

settings = get_settings()


class ExplorationStrategy(str, Enum):
    """路径探索策略"""
    DFS = "dfs"             # 深度优先
    BFS = "bfs"             # 广度优先
    ERRORS = "errors"       # 优先探索错误路径
    AVOID = "avoid"         # 避开指定地址
    MANUAL = "manual"       # 手动指定路径


@dataclass
class AngrConfig:
    """angr 分析配置"""
    target_binary: str
    arch: str = "x86_64"                # x86_64 | aarch64
    base_addr: int = None               # 基地址（None=自动检测）
    load_libs: bool = False             # 是否加载动态库
    entry_point: int = None             # 入口点地址
    max_steps: int = 100                # 最大探索步数
    timeout: int = 300                  # 超时秒数
    strategy: ExplorationStrategy = ExplorationStrategy.BFS
    avoid_addrs: list[int] = field(default_factory=list)
    find_addrs: list[int] = field(default_factory=list)
    stdin_size: int = 64                # 符号输入大小
    args: list[str] = field(default_factory=list)
    env_vars: dict[str, str] = field(default_factory=dict)


@dataclass
class PathInfo:
    """探索路径信息"""
    path_id: str
    addr: int
    basic_block: list[int]
    is_sat: bool
    constraints_count: int
    input_bytes: bytes = b""
    reaches_crash: bool = False
    reaches_find: bool = False


@dataclass
class SymbolicState:
    """符号执行状态"""
    state_id: str
    addr: int
    registers: dict[str, int] = field(default_factory=dict)
    memory_writes: list[dict] = field(default_factory=list)
    constraints: list[str] = field(default_factory=list)


class AngrBridge:
    """angr 符号执行引擎桥接

    核心职责:
    1. 加载二进制并构建 angr Project
    2. 符号执行探索路径
    3. 约束求解生成触发特定路径的输入
    4. 崩溃路径分析与 PoC 输入生成
    """

    def __init__(self):
        self._angr_available = None
        self._projects: dict[str, object] = {}  # task_id -> Project
        self._results: dict[str, dict] = {}

    def is_available(self) -> bool:
        """检查 angr 是否可用"""
        if self._angr_available is None:
            try:
                import angr
                self._angr_available = True
            except ImportError:
                self._angr_available = False
        return self._angr_available

    def get_version(self) -> Optional[str]:
        """获取 angr 版本"""
        if not self.is_available():
            return None
        try:
            import angr
            return getattr(angr, "__version__", "unknown")
        except Exception:
            return None

    def load_binary(self, config: AngrConfig) -> dict:
        """加载二进制文件并创建 angr Project"""
        if not self.is_available():
            return {"success": False, "error": "angr not installed"}

        if not os.path.isfile(config.target_binary):
            return {"success": False, "error": f"Binary not found: {config.target_binary}"}

        try:
            import angr
            project = angr.Project(
                config.target_binary,
                main_opts={"base_addr": config.base_addr} if config.base_addr else {},
                load_libs=config.load_libs,
                auto_load_libs=False,
            )

            task_id = hashlib.sha256(
                f"{config.target_binary}:{time.time()}".encode()
            ).hexdigest()[:12]

            self._projects[task_id] = {
                "project": project,
                "config": config,
                "loaded_at": time.time(),
            }

            return {
                "success": True,
                "task_id": task_id,
                "arch": project.arch.name,
                "entry": hex(project.entry),
                "filename": os.path.basename(config.target_binary),
            }
        except Exception as e:
            return {"success": False, "error": str(e)}

    def explore_paths(self, task_id: str, config: AngrConfig = None) -> dict:
        """探索程序路径"""
        if not self.is_available():
            return {"success": False, "error": "angr not installed"}

        proj_info = self._projects.get(task_id)
        if not proj_info:
            return {"success": False, "error": "Project not loaded"}

        project = proj_info["project"]
        cfg = config or proj_info["config"]

        try:
            import angr
            import claripy

            # 创建初始状态
            if cfg.entry_point:
                state = project.factory.blank_state(addr=cfg.entry_point)
            else:
                state = project.factory.entry_state()

            # 设置符号输入
            if cfg.stdin_size > 0:
                stdin_data = claripy.BVS("stdin", cfg.stdin_size * 8)
                state.posix.stdin = stdin_data

            # 创建模拟管理器
            simgr = project.factory.simulation_manager(state)

            # 设置探索策略
            explore_kwargs = {}
            if cfg.avoid_addrs:
                explore_kwargs["avoid"] = cfg.avoid_addrs
            if cfg.find_addrs:
                explore_kwargs["find"] = cfg.find_addrs

            # 执行探索
            start_time = time.time()
            if cfg.strategy == ExplorationStrategy.ERRORS:
                simgr.explore(
                    find=cfg.find_addrs if cfg.find_addrs else None,
                    avoid=cfg.avoid_addrs if cfg.avoid_addrs else None,
                    n=cfg.max_steps,
                )
            elif cfg.find_addrs:
                simgr.explore(find=cfg.find_addrs, avoid=cfg.avoid_addrs)
            else:
                simgr.step(n=cfg.max_steps)

            elapsed = time.time() - start_time

            # 收集结果
            paths = []
            for i, dead in enumerate(simgr.deadended[:20]):
                path_id = f"dead_{i}"
                paths.append(PathInfo(
                    path_id=path_id,
                    addr=dead.addr,
                    basic_block=[dead.addr],
                    is_sat=True,
                    constraints_count=len(dead.solver.constraints),
                ))

            found_paths = []
            for i, found in enumerate(simgr.found[:10]):
                path_id = f"found_{i}"
                try:
                    input_data = found.posix.stdin.concretize()
                    input_bytes = b"".join(
                        bytes([b]) if isinstance(b, int) else bytes(b)
                        for b in (input_data if isinstance(input_data, (list, tuple)) else [input_data])
                    )
                except Exception:
                    input_bytes = b""

                found_paths.append(PathInfo(
                    path_id=path_id,
                    addr=found.addr,
                    basic_block=[found.addr],
                    is_sat=found.solver.satisfiable(),
                    constraints_count=len(found.solver.constraints),
                    input_bytes=input_bytes[:256],
                    reaches_find=True,
                ))

            errored_paths = []
            for i, err in enumerate(simgr.errored[:10]):
                path_id = f"error_{i}"
                errored_paths.append(PathInfo(
                    path_id=path_id,
                    addr=err.state.addr,
                    basic_block=[err.state.addr],
                    is_sat=True,
                    constraints_count=0,
                    reaches_crash=True,
                ))

            result = {
                "success": True,
                "task_id": task_id,
                "elapsed_seconds": round(elapsed, 2),
                "deadended_count": len(simgr.deadended),
                "found_count": len(simgr.found),
                "errored_count": len(simgr.errored),
                "active_count": len(simgr.active),
                "deadended": [self._path_to_dict(p) for p in paths],
                "found": [self._path_to_dict(p) for p in found_paths],
                "errored": [self._path_to_dict(p) for p in errored_paths],
            }

            self._results[task_id] = result
            return result

        except Exception as e:
            return {"success": False, "error": str(e)}

    def solve_for_input(self, task_id: str, target_addr: int) -> dict:
        """求解到达指定地址的输入"""
        if not self.is_available():
            return {"success": False, "error": "angr not installed"}

        proj_info = self._projects.get(task_id)
        if not proj_info:
            return {"success": False, "error": "Project not loaded"}

        project = proj_info["project"]

        try:
            import angr
            import claripy

            state = project.factory.entry_state()
            simgr = project.factory.simulation_manager(state)

            simgr.explore(find=[target_addr])

            if simgr.found:
                found = simgr.found[0]
                if found.solver.satisfiable():
                    try:
                        input_data = found.posix.stdin.concretize()
                        input_bytes = b"".join(
                            bytes([b]) if isinstance(b, int) else bytes(b)
                            for b in (input_data if isinstance(input_data, (list, tuple)) else [input_data])
                        )
                    except Exception:
                        input_bytes = b""

                    return {
                        "success": True,
                        "satisfiable": True,
                        "input_hex": input_bytes[:256].hex(),
                        "input_bytes": input_bytes[:256],
                        "path_length": len(simgr.found),
                    }

            return {"success": True, "satisfiable": False, "reason": "No path found to target address"}

        except Exception as e:
            return {"success": False, "error": str(e)}

    def analyze_crash_path(self, binary_path: str, crash_addr: int,
                           stack_addrs: list[int] = None) -> dict:
        """分析崩溃路径，生成触发输入"""
        config = AngrConfig(
            target_binary=binary_path,
            find_addrs=[crash_addr] if crash_addr else [],
            avoid_addrs=[],
            max_steps=200,
        )

        load_result = self.load_binary(config)
        if not load_result.get("success"):
            return load_result

        task_id = load_result["task_id"]

        # 探索到崩溃地址
        result = self.solve_for_input(task_id, crash_addr)

        if result.get("satisfiable"):
            result["task_id"] = task_id
            result["crash_addr"] = hex(crash_addr)
            result["trigger_input_hex"] = result.get("input_hex", "")

        return result

    def get_cfg(self, task_id: str) -> dict:
        """获取控制流图摘要"""
        proj_info = self._projects.get(task_id)
        if not proj_info:
            return {"success": False, "error": "Project not loaded"}

        project = proj_info["project"]

        try:
            import angr
            cfg = project.analyses.CFGFast()

            nodes = []
            for node in cfg.nodes()[:100]:
                nodes.append({
                    "addr": hex(node.addr),
                    "size": node.size,
                    "successors": [hex(s.addr) for s in cfg.successors(node)],
                })

            return {
                "success": True,
                "task_id": task_id,
                "total_nodes": len(cfg.nodes()),
                "total_edges": len(cfg.edges()),
                "nodes_sample": nodes,
            }
        except Exception as e:
            return {"success": False, "error": str(e)}

    def get_result(self, task_id: str) -> dict:
        """获取分析结果"""
        return self._results.get(task_id, {"success": False, "error": "No result found"})

    def cleanup(self, task_id: str):
        """清理项目资源"""
        self._projects.pop(task_id, None)
        self._results.pop(task_id, None)

    @staticmethod
    def _path_to_dict(path: PathInfo) -> dict:
        return {
            "path_id": path.path_id,
            "addr": hex(path.addr),
            "is_sat": path.is_sat,
            "constraints_count": path.constraints_count,
            "input_hex": path.input_bytes.hex() if path.input_bytes else "",
            "reaches_crash": path.reaches_crash,
            "reaches_find": path.reaches_find,
        }


# 全局单例
angr_bridge = AngrBridge()
