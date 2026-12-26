"""任务数据模型"""
import uuid
from datetime import datetime
from sqlalchemy import String, DateTime, Integer, Text
from sqlalchemy.orm import Mapped, mapped_column
from app.core.database import Base
import enum


class TaskStatus(str, enum.Enum):
    PENDING = "pending"
    RUNNING = "running"
    PAUSED = "paused"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class Task(Base):
    __tablename__ = "tasks"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    target_os: Mapped[str] = mapped_column(String(64), nullable=False)
    target_family: Mapped[str] = mapped_column(String(16), nullable=True)
    target_kernel_version: Mapped[str] = mapped_column(String(64), nullable=True)
    scopes: Mapped[str] = mapped_column(Text, nullable=True)  # JSON array of ScanScope
    mode: Mapped[str] = mapped_column(String(16), default="blackbox")  # blackbox/graybox/whitebox
    hypotheses: Mapped[str] = mapped_column(Text, default="[]")  # JSON array of attack hypotheses
    duration_hours: Mapped[int] = mapped_column(Integer, default=6)
    status: Mapped[str] = mapped_column(String(16), default=TaskStatus.PENDING.value)
    vm_count: Mapped[int] = mapped_column(Integer, default=4)
    crash_count: Mapped[int] = mapped_column(Integer, default=0)
    coverage_percent: Mapped[float] = mapped_column(nullable=True)
    error_message: Mapped[str] = mapped_column(Text, nullable=True)

    # 镜像与引擎配置
    image_path: Mapped[str] = mapped_column(String(512), nullable=True)
    image_format: Mapped[str] = mapped_column(String(16), nullable=True)
    fuzz_engine: Mapped[str] = mapped_column(String(32), nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    started_at: Mapped[datetime] = mapped_column(DateTime, nullable=True)
    finished_at: Mapped[datetime] = mapped_column(DateTime, nullable=True)
