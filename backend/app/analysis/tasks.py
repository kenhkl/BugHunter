"""AI 分析 Celery 任务"""
from app.core.celery_app import celery_app


@celery_app.task(name="analysis.generate_report")
def generate_report(crash_id: str, context: dict = None):
    """为崩溃生成报告草稿"""
    return {
        "crash_id": crash_id,
        "report": {
            "title": "",
            "vuln_summary": "",
            "reproduce_steps": "",
            "root_cause": "",
            "fix_suggestion": "",
            "exploitability_score": 0.0,
        },
    }
