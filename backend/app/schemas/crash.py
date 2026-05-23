"""Pydantic schema - 崩溃"""
from pydantic import BaseModel, Field
from enum import Enum
from datetime import datetime


class CrashSeverity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class CrashClassification(str, Enum):
    REAL_VULN = "real_vuln"
    FALSE_POSITIVE = "false_positive"
    UNCERTAIN = "uncertain"


class StackFrame(BaseModel):
    module: str
    offset: str
    symbol: str | None = None


class CrashEvent(BaseModel):
    crash_id: str
    vm_id: str
    target_os: str
    timestamp: datetime
    crash_type: str
    stack_trace: list[StackFrame]
    stack_hash: str
    registers: dict[str, str]
    severity: CrashSeverity
    crash_address: str | None = None


class CrashResponse(BaseModel):
    id: str
    task_id: str
    vm_id: str
    target_os: str
    crash_type: str | None
    stack_trace: list | dict
    stack_hash: str
    registers: dict | None
    crash_address: str | None
    severity: str
    llm_classification: str | None
    human_classification: str | None
    exploitability_score: float
    exploitability_adjust: int
    llm_root_cause: str | None
    llm_analysis: str | None
    llm_fix_suggestion: str | None
    artifact_url: str | None
    priority: int
    notes: str | None
    duplicate_of: str | None
    created_at: datetime
    confirmed_at: datetime | None

    class Config:
        from_attributes = True


class CrashConfirmRequest(BaseModel):
    crash_id: str
    classification: CrashClassification
    exploitability_adjust: int = Field(default=0, ge=-3, le=3)
    priority: int = Field(default=1, ge=1, le=3)
    notes: str | None = None


class CrashListResponse(BaseModel):
    crashes: list[CrashResponse]
    total: int
    classified: int
    unclassified: int
    real_vulns: int
