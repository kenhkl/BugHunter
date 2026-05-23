"""Celery 任务队列配置"""
from celery import Celery
from app.core.config import get_settings

settings = get_settings()

celery_app = Celery(
    "bughunter",
    broker=settings.celery_broker_url,
    backend=settings.celery_result_backend,
    include=[
        "app.fuzz.tasks",
        "app.crash.tasks",
        "app.analysis.tasks",
    ],
)

celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="Asia/Shanghai",
    enable_utc=True,
    task_track_started=True,
    task_time_limit=86400,  # 24 hours max
    task_soft_time_limit=82800,  # 23 hours soft
    worker_max_tasks_per_child=100,
)
