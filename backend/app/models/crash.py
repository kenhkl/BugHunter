"""崩溃数据模型"""
import uuid
from datetime import datetime
from sqlalchemy import String, DateTime, Integer, Float, Text, Boolean
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.dialects.postgresql import JSONB
from app.core.database import Base


class Crash(Base):
    __tablename__ = "crashes"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    task_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    vm_id: Mapped[str] = mapped_column(String(36), nullable=False)
    target_os: Mapped[str] = mapped_column(String(32), nullable=False)

    # Stack
    crash_type: Mapped[str] = mapped_column(String(64), nullable=True)
    stack_trace: Mapped[dict] = mapped_column(JSONB, default=list)
    stack_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)

    # Registers & State
    registers: Mapped[dict] = mapped_column(JSONB, default=dict)
    crash_address: Mapped[str] = mapped_column(String(32), nullable=True)

    # Classification
    human_classification: Mapped[str] = mapped_column(String(32), nullable=True)
    llm_classification: Mapped[str] = mapped_column(String(32), nullable=True)
    is_real_vuln: Mapped[bool] = mapped_column(Boolean, nullable=True)

    # Severity & Scoring
    severity: Mapped[str] = mapped_column(String(16), default="medium")
    exploitability_score: Mapped[float] = mapped_column(Float, default=0.0)
    exploitability_adjust: Mapped[int] = mapped_column(Integer, default=0)

    # LLM Analysis
    llm_root_cause: Mapped[str] = mapped_column(Text, nullable=True)
    llm_analysis: Mapped[str] = mapped_column(Text, nullable=True)
    llm_fix_suggestion: Mapped[str] = mapped_column(Text, nullable=True)

    # Artifacts
    artifact_url: Mapped[str] = mapped_column(String(512), nullable=True)
    poc_code: Mapped[str] = mapped_column(Text, nullable=True)

    # Metadata
    priority: Mapped[int] = mapped_column(Integer, default=1)
    notes: Mapped[str] = mapped_column(Text, nullable=True)
    duplicate_of: Mapped[str] = mapped_column(String(36), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    confirmed_at: Mapped[datetime] = mapped_column(DateTime, nullable=True)
