"""Pydantic schema - 任务"""
from pydantic import BaseModel, Field, model_validator
from enum import Enum
from datetime import datetime


class ScanScopeEnum(str, Enum):
    KERNEL_DRIVER = "kernel_driver"
    SYSTEM_SERVICE = "system_service"
    NETWORK_STACK = "network_stack"
    FILE_SYSTEM = "file_system"
    IPC = "ipc"


class ScanModeEnum(str, Enum):
    BLACKBOX = "blackbox"
    GRAYBOX = "graybox"
    WHITEBOX = "whitebox"


class TaskCreate(BaseModel):
    target_os: str = Field(..., min_length=1, max_length=64,
                           description="OS 标识: 预置名 (如 'linux_6.1') 或自定义名称")
    target_family: str | None = Field(None,
                                       description="OS 家族: linux/windows/darwin/other. 省略时自动推断.")
    target_kernel_version: str | None = None
    scopes: list[ScanScopeEnum] = [ScanScopeEnum.KERNEL_DRIVER]
    mode: ScanModeEnum = Field(
        default=ScanModeEnum.BLACKBOX,
        description="扫描模式: blackbox(纯黑盒) / graybox(灰盒: 带符号/配置/补丁信息) / whitebox(白盒: 带源码/补丁分析假设)",
    )
    hypotheses: list[dict] = Field(
        default_factory=list,
        description="白/灰盒攻击假设列表，灰盒与白盒模式至少需要一条",
    )
    duration_hours: int = Field(default=6, ge=1, le=24)
    vm_count: int = Field(default=4, ge=1, le=16)
    image_path: str | None = Field(None, description="VM 镜像路径 (qcow2/vmdk/iso)")
    image_format: str | None = Field(None, description="镜像格式: qcow2/vmdk/iso")
    fuzz_engine: str | None = Field(None, description="强制指定 Fuzz 引擎: syzkaller/aflpp/dynamorio")

    @model_validator(mode="after")
    def auto_infer_family(self):
        if not self.target_family:
            from app.core.os_registry import resolve_family
            self.target_family = resolve_family(self.target_os)
        valid_families = {"linux", "windows", "darwin", "other"}
        if self.target_family not in valid_families:
            raise ValueError(f"target_family must be one of {valid_families}")
        if self.mode in (ScanModeEnum.GRAYBOX, ScanModeEnum.WHITEBOX) and not self.hypotheses:
            raise ValueError(
                f"{self.mode.value} mode requires at least one hypothesis"
            )
        return self


class TaskResponse(BaseModel):
    id: str
    target_os: str
    target_family: str | None = None
    target_kernel_version: str | None
    scopes: str | None
    mode: str = "blackbox"
    hypotheses: str | None = None
    duration_hours: int
    status: str
    vm_count: int
    crash_count: int
    coverage_percent: float | None
    error_message: str | None
    image_path: str | None = None
    image_format: str | None = None
    fuzz_engine: str | None = None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None

    class Config:
        from_attributes = True


class TaskHypothesesUpdate(BaseModel):
    hypotheses: list[dict] = Field(default_factory=list)
    replace: bool = False


class TaskListResponse(BaseModel):
    tasks: list[TaskResponse]
    total: int
    running: int
    completed: int


class OSInfo(BaseModel):
    os_id: str
    display_name: str
    family: str
    has_image: bool = False


class OSListResponse(BaseModel):
    presets: list[OSInfo]
    custom_count: int


class CustomOSRequest(BaseModel):
    os_id: str = Field(..., min_length=1, max_length=64)
    display_name: str = ""
    family: str = ""
    image_path: str = ""
    kernel_path: str = ""
    image_format: str = "qcow2"
    arch: str = "amd64"
