"""漏洞报告导出 - Markdown / JSON"""
from __future__ import annotations

import json
from datetime import datetime


def _cf(crash, name: str, default=None):
    """兼容 ORM 对象与 dict 的字段读取"""
    if crash is None:
        return default
    if isinstance(crash, dict):
        return crash.get(name, default)
    return getattr(crash, name, default)


class ReportExporter:
    """将 Report 与 Crash 证据渲染为可交付格式"""

    def render_markdown(self, report, crash=None) -> str:
        evidence = _cf(crash, "evidence") or {}
        matched = evidence.get("matched_hypotheses") or []
        stack = _cf(crash, "stack_trace") or []
        crash_type = _cf(crash, "crash_type") or "unknown"

        lines = [
            f"# 漏洞报告 - {report.title or report.crash_id}",
            "",
            "## 基础信息",
            f"- **报告ID**: {report.id}",
            f"- **崩溃ID**: {report.crash_id}",
            f"- **任务ID**: {report.task_id}",
            f"- **可利用性评分**: {report.exploitability_score}/10",
            f"- **CVSS评分**: {report.cvss_score or 'N/A'}",
            f"- **状态**: {report.status}",
            f"- **确认人**: {report.confirmed_by or '待确认'}",
            "",
            "## 漏洞摘要",
            report.vuln_summary or "",
            "",
            "## 证据与门禁",
            f"- **崩溃类型**: {crash_type}",
            f"- **证据状态**: {_cf(crash, 'evidence_status') or 'missing'}",
            f"- **门禁结论**: {_cf(crash, 'evidence_gate_reason') or 'N/A'}",
            f"- **目标 OS**: {_cf(crash, 'target_os') or 'N/A'}",
            f"- **VM**: {_cf(crash, 'vm_id') or 'N/A'}",
        ]

        if _cf(crash, "artifact_url"):
            lines.append(f"- **产物**: {_cf(crash, 'artifact_url')}")
        if _cf(crash, "duplicate_of"):
            lines.append(f"- **重复主崩溃**: {_cf(crash, 'duplicate_of')}")

        if _cf(crash, "poc_code"):
            lines += ["", "### PoC", "```", str(_cf(crash, "poc_code")), "```"]

        if stack:
            lines += ["", "### 调用栈", "```"]
            for i, frame in enumerate(stack[:10]):
                if isinstance(frame, dict):
                    lines.append(
                        f"#{i} {frame.get('module', '?')}:"
                        f"{frame.get('symbol', '?')}+{frame.get('offset', '?')}"
                    )
            lines.append("```")

        raw_log = (
            _cf(crash, "raw_log")
            or evidence.get("raw_log")
            or evidence.get("raw_snippet")
        )
        if raw_log:
            lines += ["", "### 原始日志", "```", str(raw_log)[:2000], "```"]

        if matched:
            lines += ["", "### 命中的攻击假设"]
            for match in matched:
                reasons = ", ".join(match.get("reasons") or [])
                lines.append(
                    f"- {match.get('hypothesis_id')} "
                    f"(score={match.get('score')}, reasons={reasons})"
                )

        lines += [
            "",
            "## 复现步骤",
            report.reproduce_steps or "",
            "",
            "## 根因分析",
            report.root_cause or "分析中...",
            "",
            "## 修复建议",
            report.fix_suggestion or "待补充...",
            "",
            "---",
            f"*由 BugHunter 自动生成 · {datetime.utcnow().isoformat()}*",
        ]
        return "\n".join(lines)

    def render_json(self, report, crash=None) -> dict:
        return {
            "report_id": report.id,
            "crash_id": report.crash_id,
            "task_id": report.task_id,
            "title": report.title,
            "vuln_summary": report.vuln_summary,
            "reproduce_steps": report.reproduce_steps,
            "root_cause": report.root_cause,
            "fix_suggestion": report.fix_suggestion,
            "exploitability_score": report.exploitability_score,
            "cvss_score": report.cvss_score,
            "status": report.status,
            "confirmed_by": report.confirmed_by,
            "created_at": report.created_at.isoformat() if report.created_at else None,
            "confirmed_at": report.confirmed_at.isoformat() if report.confirmed_at else None,
            "crash": {
                "crash_type": _cf(crash, "crash_type"),
                "target_os": _cf(crash, "target_os"),
                "vm_id": _cf(crash, "vm_id"),
                "stack_trace": _cf(crash, "stack_trace") or [],
                "registers": _cf(crash, "registers") or {},
                "crash_address": _cf(crash, "crash_address"),
                "evidence": _cf(crash, "evidence") or {},
                "evidence_status": _cf(crash, "evidence_status"),
                "evidence_gate_reason": _cf(crash, "evidence_gate_reason"),
                "poc_code": _cf(crash, "poc_code"),
                "artifact_url": _cf(crash, "artifact_url"),
                "duplicate_of": _cf(crash, "duplicate_of"),
            },
        }

    def render(self, report, fmt: str = "markdown", crash=None) -> tuple[str, str, str]:
        """返回 (规范格式, 内容, 文件扩展名)"""
        fmt = (fmt or "markdown").lower()
        if fmt == "json":
            content = json.dumps(
                self.render_json(report, crash),
                ensure_ascii=False,
                indent=2,
            )
            return "json", content, "json"
        if fmt in ("markdown", "md"):
            return "markdown", self.render_markdown(report, crash), "md"
        raise ValueError(f"Unsupported report format: {fmt}")


report_exporter = ReportExporter()
