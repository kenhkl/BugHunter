"""报告数据模型"""
import uuid
from datetime import datetime
from sqlalchemy import String, DateTime, Integer, Float, Text
from sqlalchemy.orm import Mapped, mapped_column
from app.core.database import Base


class Report(Base):
    __tablename__ = "reports"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    crash_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    task_id: Mapped[str] = mapped_column(String(36), nullable=False)

    # Report content (Markdown)
    title: Mapped[str] = mapped_column(String(256), nullable=True)
    vuln_summary: Mapped[str] = mapped_column(Text, nullable=True)
    reproduce_steps: Mapped[str] = mapped_column(Text, nullable=True)
    root_cause: Mapped[str] = mapped_column(Text, nullable=True)
    fix_suggestion: Mapped[str] = mapped_column(Text, nullable=True)

    # Scoring
    exploitability_score: Mapped[float] = mapped_column(Float, default=0.0)
    cvss_score: Mapped[float] = mapped_column(Float, nullable=True)

    # Status
    status: Mapped[str] = mapped_column(String(16), default="draft")
    confirmed_by: Mapped[str] = mapped_column(String(64), nullable=True)
    exported: Mapped[bool] = mapped_column(default=False)
    export_format: Mapped[str] = mapped_column(String(16), nullable=True)

    # Timeline
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    confirmed_at: Mapped[datetime] = mapped_column(DateTime, nullable=True)
    exported_at: Mapped[datetime] = mapped_column(DateTime, nullable=True)
