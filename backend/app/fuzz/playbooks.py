"""OS Playbooks 与假设驱动的 Fuzz 指令生成"""
from __future__ import annotations

import json
import os
import re
from typing import Any

from app.core.os_registry import resolve_family

PLAYBOOKS: dict[str, dict[str, Any]] = {
    "linux": {
        "name": "linux-kernel",
        "family": "linux",
        "engine": "syzkaller",
        "default_scopes": ["kernel_driver", "network_stack", "file_system", "ipc"],
        "syscalls": [
            "open", "read", "write", "ioctl", "mmap", "socket", "setsockopt",
            "io_uring_setup", "bpf", "keyctl", "msgctl", "unshare", "clone",
        ],
        "dictionary_terms": [
            "ioctl", "setsockopt", "io_uring", "bpf", "keyctl", "userfaultfd",
        ],
        "notes": "Linux 内核与驱动 Fuzz 默认使用 syzkaller，优先覆盖内核子系统。",
    },
    "windows": {
        "name": "windows-kernel",
        "family": "windows",
        "engine": "dynamorio",
        "default_scopes": ["kernel_driver", "system_service", "file_system", "ipc"],
        "syscalls": [
            "NtCreateFile", "NtReadFile", "NtWriteFile", "NtDeviceIoControlFile",
            "NtCreateSection", "NtMapViewOfSection",
        ],
        "dictionary_terms": [
            "DeviceIoControl", "NtDeviceIoControlFile", "NtCreateFile",
            "NtCreateSection",
        ],
        "notes": "Windows 内核/驱动默认使用 DynamoRIO 或 syzkaller windows 目标。",
    },
    "darwin": {
        "name": "darwin-kernel",
        "family": "darwin",
        "engine": "syzkaller",
        "default_scopes": ["kernel_driver", "system_service", "file_system", "ipc"],
        "syscalls": ["open", "read", "write", "ioctl", "mmap", "fcntl"],
        "dictionary_terms": ["ioctl", "fcntl", "mmap"],
        "notes": "macOS/Darwin 优先 syscall 与驱动接口 Fuzz。",
    },
    "other": {
        "name": "generic-os",
        "family": "other",
        "engine": "syzkaller",
        "default_scopes": ["kernel_driver"],
        "syscalls": ["open", "read", "write", "ioctl"],
        "dictionary_terms": ["ioctl"],
        "notes": "其他操作系统使用通用配置，需按目标补充 syscall/接口。",
    },
}

_USERSPACE_SCOPES = {"system_service"}


def get_playbook(
    target_os: str | None = None,
    family: str | None = None,
    scope: str | None = None,
) -> dict[str, Any]:
    """按 OS/家族/scope 返回 playbook 配置"""
    resolved_family = family or (resolve_family(target_os) if target_os else "other")
    base = PLAYBOOKS.get(resolved_family, PLAYBOOKS["other"])
    playbook = {
        **base,
        "syscalls": list(base.get("syscalls", [])),
        "dictionary_terms": list(base.get("dictionary_terms", [])),
    }
    if scope in _USERSPACE_SCOPES:
        playbook["scope_hint"] = "userspace"
        playbook["engine"] = "aflpp" if resolved_family != "windows" else "dynamorio"
    else:
        playbook["scope_hint"] = "kernel" if scope else "default"
    return playbook


def build_fuzz_directives(
    mode: str | None,
    hypotheses: list[dict] | None,
    playbook: dict[str, Any],
    *,
    target_os: str | None = None,
    scope: str | None = None,
) -> dict[str, Any]:
    """将模式与假设转成 Fuzz 引擎可消费的定向指令"""
    mode = (mode or "blackbox").lower()
    hypotheses = [h for h in (hypotheses or []) if isinstance(h, dict)]
    playbook_syscalls = playbook.get("syscalls", [])
    playbook_terms = playbook.get("dictionary_terms", [])

    focus_symbols: list[str] = []
    focus_syscalls: list[str] = []
    dictionary: list[str] = []
    seed_inputs: list[dict[str, str]] = []
    summarized_hypotheses: list[dict[str, Any]] = []

    hypothesis_text_parts: list[str] = []
    for hypothesis in hypotheses:
        hid = hypothesis.get("id")
        target = hypothesis.get("target") or ""
        vuln_type = hypothesis.get("vulnerability_type") or ""
        cve_id = hypothesis.get("cve_id") or ""
        symbols = hypothesis.get("symbols") or []
        if isinstance(symbols, str):
            symbols = [symbols]
        for symbol in [target, *symbols]:
            if symbol and symbol not in focus_symbols:
                focus_symbols.append(str(symbol))
        for token in [target, vuln_type, cve_id, *(symbols or [])]:
            if token:
                hypothesis_text_parts.append(str(token))
        if hypothesis.get("description"):
            hypothesis_text_parts.append(str(hypothesis["description"]))
        if cve_id and cve_id not in dictionary:
            dictionary.append(str(cve_id))
        if target and target not in dictionary:
            dictionary.append(str(target))
        for symbol in symbols:
            if symbol and symbol not in dictionary:
                dictionary.append(str(symbol))

        trigger_hex = str(hypothesis.get("trigger_input_hex") or "").strip()
        if trigger_hex:
            seed_inputs.append({"hypothesis_id": hid or "", "data_hex": trigger_hex})

        summarized_hypotheses.append({
            "id": hid,
            "source": hypothesis.get("source"),
            "target": target,
            "vulnerability_type": vuln_type,
            "cve_id": cve_id or None,
            "confidence": hypothesis.get("confidence", 0),
        })

        explicit_syscalls = hypothesis.get("syscalls") or []
        if isinstance(explicit_syscalls, str):
            explicit_syscalls = [explicit_syscalls]
        for syscall in explicit_syscalls:
            if syscall in playbook_syscalls and syscall not in focus_syscalls:
                focus_syscalls.append(syscall)

    if mode == "blackbox":
        strategy = "coverage_guided"
        focus_syscalls = []
        for term in playbook_terms:
            if term not in dictionary:
                dictionary.append(term)
    else:
        strategy = "hypothesis_directed"
        text = " ".join(hypothesis_text_parts).lower()
        for syscall in playbook_syscalls:
            if syscall.lower() in text and syscall not in focus_syscalls:
                focus_syscalls.append(syscall)
        if not focus_syscalls:
            # 灰/白盒但未显式对齐到已知 syscall 时，保留 playbook 的聚焦集合
            focus_syscalls = list(playbook_syscalls[:8])
        for term in playbook_terms:
            if term not in dictionary and any(term.lower() in p.lower() for p in hypothesis_text_parts):
                dictionary.append(term)

    return {
        "mode": mode,
        "strategy": strategy,
        "playbook": playbook.get("name", "generic-os"),
        "target_os": target_os,
        "scope": scope,
        "focus_symbols": focus_symbols,
        "focus_syscalls": focus_syscalls,
        "dictionary": dictionary[:64],
        "seed_inputs": seed_inputs,
        "hypotheses": summarized_hypotheses,
    }


def materialize_afl_inputs(
    directives: dict[str, Any],
    input_dir: str,
    dictionary_path: str | None = None,
) -> dict[str, Any]:
    """把假设中的种子与字典写入 AFL++ 输入目录/字典文件"""
    os.makedirs(input_dir, exist_ok=True)
    written_seeds: list[str] = []

    for item in directives.get("seed_inputs") or []:
        data_hex = str(item.get("data_hex") or "").strip()
        if not data_hex:
            continue
        try:
            data = bytes.fromhex(data_hex)
        except ValueError:
            continue
        name = item.get("hypothesis_id") or f"seed_{len(written_seeds)}"
        safe_name = re.sub(r"[^A-Za-z0-9_.-]", "_", str(name))
        path = os.path.join(input_dir, f"hyp_{safe_name}")
        with open(path, "wb") as f:
            f.write(data)
        written_seeds.append(path)

    written_dict = None
    if dictionary_path:
        words = [w for w in directives.get("dictionary") or [] if w]
        if words:
            os.makedirs(os.path.dirname(os.path.abspath(dictionary_path)), exist_ok=True)
            with open(dictionary_path, "w") as f:
                for word in words:
                    safe = str(word).replace('"', "")
                    f.write(f'"{safe}"\n')
            written_dict = dictionary_path

    return {
        "seeds_written": written_seeds,
        "dictionary_path": written_dict,
    }


def write_directives(workdir: str, directives: dict[str, Any]) -> str:
    """把 Fuzz 指令写入 workdir/directives.json 供引擎与 Agent 读取"""
    os.makedirs(workdir, exist_ok=True)
    path = os.path.join(workdir, "directives.json")
    with open(path, "w") as f:
        json.dump(directives, f, ensure_ascii=False, indent=2)
    return path
