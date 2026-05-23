"""Pydantic schema - 任务"""
from pydantic import BaseModel, Field
from enum import Enum
from datetime import datetime


class TargetOSEnum(str, Enum):
    LINUX_5_15 = "linux_5.15"
    LINUX_6_1 = "linux_6.1"
    LINUX_6_6 = "linux_6.6"


class ScanScopeEnum(str, Enum):
    KERNEL_DRIVER = "kernel_driver"
    SYSTEM_SERVICE = "system_service"
    NETWORK_STACK = "network_stack"
    FILE_SYSTEM = "file_system"
    IPC = "ipc"


class TaskCreate(BaseModel):
    target_os: TargetOSEnum
    target_kernel_version: str | None = None
    scopes: list[ScanScopeEnum] = [ScanScopeEnum.KERNEL_DRIVER]
    duration_hours: int = Field(default=6, ge=1, le=24)
    vm_count: int = Field(default=4, ge=1, le=16)


class TaskResponse(BaseModel):
    id: str
    target_os: str
    target_kernel_version: str | None
    scopes: str | None
    duration_hours: int
    status: str
    vm_count: int
    crash_count: int
    coverage_percent: float | None
    error_message: str | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None

    class Config:
        from_attributes = True


class TaskListResponse(BaseModel):
    tasks: list[TaskResponse]
    total: int
    running: int
    completed: int
