"""崩溃处理 Celery 任务"""
from app.core.celery_app import celery_app
import time


@celery_app.task(name="crash.process_crash_batch")
def process_crash_batch(crashes: list):
    """批量处理崩溃：聚类 + LLM 分类"""
    return {"processed": len(crashes), "status": "ok"}


@celery_app.task(name="crash.llm_classify_single")
def llm_classify_single(crash_id: str):
    """对单个崩溃进行 LLM 分类"""
    # Phase 1: 将在 phase1-llm-pipeline 中完善
    return {
        "crash_id": crash_id,
        "classification": "uncertain",
        "exploitability_score": 0.0,
    }
