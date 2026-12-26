"""任务租户归属映射表

使用独立映射表实现多租户隔离，避免对既有 tasks/crashes/reports 表做破坏性变更。
崩溃与报告通过 task_id 继承所属租户；无映射记录的旧任务视为 default 租户。
"""
from datetime import datetime
from sqlalchemy import String, DateTime
from sqlalchemy.orm import Mapped, mapped_column
from app.core.database import Base


class TaskTenant(Base):
    __tablename__ = "task_tenants"

    task_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), default="default", index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
