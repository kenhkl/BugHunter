"""任务数据模型"""
import uuid
from datetime import datetime
from sqlalchemy import String, DateTime, Enum as SAEnum, Integer, Text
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


class TargetOS(str, enum.Enum):
    LINUX_5_15 = "linux_5.15"
    LINUX_6_1 = "linux_6.1"
    LINUX_6_6 = "linux_6.6"
    WINDOWS_10 = "windows_10"
    WINDOWS_11 = "windows_11"
    MACOS_14 = "macos_14"


class ScanScope(str, enum.Enum):
    KERNEL_DRIVER = "kernel_driver"
    SYSTEM_SERVICE = "system_service"
    NETWORK_STACK = "network_stack"
    FILE_SYSTEM = "file_system"
    IPC = "ipc"


class Task(Base):
    __tablename__ = "tasks"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    target_os: Mapped[str] = mapped_column(String(32), nullable=False)
    target_kernel_version: Mapped[str] = mapped_column(String(64), nullable=True)
    scopes: Mapped[str] = mapped_column(Text, nullable=True)  # JSON array of ScanScope
    duration_hours: Mapped[int] = mapped_column(Integer, default=6)
    status: Mapped[str] = mapped_column(String(16), default=TaskStatus.PENDING.value)
    vm_count: Mapped[int] = mapped_column(Integer, default=4)
    crash_count: Mapped[int] = mapped_column(Integer, default=0)
    coverage_percent: Mapped[float] = mapped_column(nullable=True)
    error_message: Mapped[str] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    started_at: Mapped[datetime] = mapped_column(DateTime, nullable=True)
    finished_at: Mapped[datetime] = mapped_column(DateTime, nullable=True)
