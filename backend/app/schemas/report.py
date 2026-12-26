"""Pydantic schema - 报告"""
from pydantic import BaseModel
from datetime import datetime


class ReportResponse(BaseModel):
    id: str
    crash_id: str
    task_id: str
    title: str | None
    vuln_summary: str | None
    reproduce_steps: str | None
    root_cause: str | None
    fix_suggestion: str | None
    exploitability_score: float
    cvss_score: float | None
    status: str
    confirmed_by: str | None
    exported: bool
    export_format: str | None
    created_at: datetime
    confirmed_at: datetime | None
    exported_at: datetime | None
    export_content: str | None = None
    export_filename: str | None = None

    class Config:
        from_attributes = True


class ReportConfirmRequest(BaseModel):
    exploitability_adjust: int = 0
    notes: str | None = None


class ReportExportRequest(BaseModel):
    format: str = "markdown"


class ReportListResponse(BaseModel):
    reports: list[ReportResponse]
    total: int
    drafts: int
    confirmed: int
    exported: int
