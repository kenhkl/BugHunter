"""报告生成器"""
import uuid
from datetime import datetime
from openai import OpenAI
from app.core.config import get_settings

settings = get_settings()


class ReportGenerator:
    """AI 驱动的漏洞报告生成"""

    def __init__(self):
        self.client = OpenAI(api_key=settings.openai_api_key) if settings.openai_api_key else None

    async def generate(self, crash: dict, analysis: dict, task_id: str) -> dict:
        """生成完整的漏洞报告"""
        report_id = str(uuid.uuid4())
        crash_id = crash.get("crash_id", str(uuid.uuid4()))

        # 构建报告内容
        title = self._generate_title(crash, analysis)
        vuln_summary = self._generate_summary(crash, analysis)
        reproduce_steps = self._generate_reproduce_steps(crash)
        root_cause = analysis.get("root_cause", {}).get("detailed_analysis", "Analysis pending.")
        fix_suggestion = analysis.get("fix_suggestion", "Pending review.")
        score = analysis.get("exploitability_score", 0.0)

        # 持久化到数据库 (lazy import to avoid circular deps)
        from app.core.database import async_session
        from app.models.report import Report
        async with async_session() as db:
            report = Report(
                id=report_id,
                crash_id=crash_id,
                task_id=task_id,
                title=title,
                vuln_summary=vuln_summary,
                reproduce_steps=reproduce_steps,
                root_cause=root_cause,
                fix_suggestion=fix_suggestion,
                exploitability_score=score,
            )
            db.add(report)
            await db.commit()

        return {
            "report_id": report_id,
            "crash_id": crash_id,
            "title": title,
            "vuln_summary": vuln_summary,
            "reproduce_steps": reproduce_steps,
            "root_cause": root_cause,
            "fix_suggestion": fix_suggestion,
            "exploitability_score": score,
        }

    def _generate_title(self, crash: dict, analysis: dict) -> str:
        """生成报告标题"""
        vuln_type = analysis.get("vulnerability_type", crash.get("crash_type", "unknown"))
        subsystem = analysis.get("root_cause", {}).get("subsystem", "kernel")

        type_map = {
            "use-after-free": "UAF",
            "out-of-bounds": "越界访问",
            "double-free": "Double Free",
            "null_deref": "空指针解引用",
            "race": "竞态条件",
            "general_protection": "通用保护异常",
            "kernel_panic": "内核 Panic",
            "memory_corruption": "内存损坏",
        }
        type_label = type_map.get(vuln_type.lower(), vuln_type)

        return f"[{subsystem.upper()}] {type_label} 漏洞 - {datetime.utcnow().strftime('%Y%m%d')}"

    def _generate_summary(self, crash: dict, analysis: dict) -> str:
        """生成漏洞摘要（Markdown）"""
        vuln_type = analysis.get("vulnerability_type", crash.get("crash_type", "unknown"))
        score = analysis.get("exploitability_score", 0)
        subsystem = analysis.get("root_cause", {}).get("subsystem", "kernel")
        exploit_eval = analysis.get("exploitability_details", {})

        parts = [
            f"## 漏洞摘要",
            f"",
            f"- **漏洞类型**: {vuln_type}",
            f"- **影响子系统**: {subsystem}",
            f"- **可利用性评分**: {score}/10",
            f"- **利用难度**: {exploit_eval.get('difficulty', '待评估')}",
            f"- **影响范围**: {crash.get('target_os', 'Linux')}",
            f"",
            f"该漏洞存在于 {subsystem} 子系统中，属于 {vuln_type} 类型。",
        ]

        reasoning = analysis.get("llm_confidence", 0)
        if reasoning:
            parts.append(f"AI 置信度: {reasoning}%")

        return "\n".join(parts)

    def _generate_reproduce_steps(self, crash: dict) -> str:
        """生成复现步骤"""
        crash_type = crash.get("crash_type", "unknown")
        crash_addr = crash.get("crash_address", "")

        lines = [
            "## 复现步骤",
            "",
            "### 环境准备",
            f"- 系统: {crash.get('target_os', 'Linux')}",
            f"- 触发方式: {crash_type}",
        ]

        if crash_addr:
            lines.append(f"- 崩溃地址: {crash_addr}")

        lines.extend([
            "",
            "### 触发方法",
            "```bash",
            "# 1. 构建测试内核（已集成 KASAN/KCOV）",
            "# 2. 运行以下 syzkaller repro 程序:",
            f"# ./syz-repro {crash.get('crash_id', 'sample')}",
            "```",
            "",
            "### 预期现象",
            f"- 内核 {crash_type} 崩溃",
            "- 详见附件中的完整崩溃日志",
        ])

        return "\n".join(lines)

    def export_markdown(self, report) -> str:
        """导出 Markdown 格式报告"""
        return f"""# 漏洞报告 - BugHunter

## 基础信息
- **漏洞ID**: {report.crash_id}
- **任务ID**: {report.task_id}
- **可利用性评分**: {report.exploitability_score}/10
- **CVSS评分**: {report.cvss_score or 'N/A'}
- **状态**: {report.status}
- **确认人**: {report.confirmed_by or '待确认'}

{report.vuln_summary or ''}

{report.reproduce_steps or ''}

## 根因分析
{report.root_cause or '分析中...'}

## 修复建议
{report.fix_suggestion or '待补充...'}

---
*由 BugHunter AI 自动生成 · {report.created_at.isoformat()}*
"""


report_generator = ReportGenerator()
