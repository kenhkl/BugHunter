"""崩溃处理 Celery 任务"""
import json

from app.core.celery_app import celery_app


@celery_app.task(name="crash.process_crash_batch")
def process_crash_batch(crashes: list):
    """批量处理崩溃：逐个触发 LLM 分类"""
    for crash in crashes:
        crash_id = crash.get("crash_id") if isinstance(crash, dict) else crash
        if crash_id:
            llm_classify_single.delay(crash_id)
    return {"processed": len(crashes), "status": "ok"}


@celery_app.task(name="crash.llm_classify_single")
def llm_classify_single(crash_id: str):
    """对单个崩溃进行 LLM 分类，更新数据库"""
    from sqlalchemy import select, create_engine
    from sqlalchemy.orm import Session
    from app.models.crash import Crash
    from app.models.report import Report
    from app.models.task import Task
    from app.crash.triage import llm_triage
    from app.crash.evidence import crash_evidence_gate
    from app.analysis.hypotheses import hypothesis_builder
    from app.core.config import get_settings

    settings = get_settings()
    engine = create_engine(settings.database_url_sync)

    try:
        with Session(engine) as db:
            crash = db.execute(select(Crash).where(Crash.id == crash_id)).scalar_one_or_none()
            if not crash:
                return {"crash_id": crash_id, "status": "not_found"}

            # 构造 triage 输入（带证据门禁所需上下文）
            crash_dict = {
                "crash_id": crash.id,
                "crash_type": crash.crash_type or "unknown",
                "crash_address": crash.crash_address or "",
                "stack_trace": crash.stack_trace or [],
                "registers": crash.registers or {},
                "vm_id": crash.vm_id,
                "target_os": crash.target_os,
                "stack_hash": crash.stack_hash,
                "artifact_url": crash.artifact_url,
                "poc_code": crash.poc_code,
                "evidence": crash.evidence or {},
            }

            # 启发式预过滤
            should_classify, reason = llm_triage.heuristic_filter(crash_dict)

            if should_classify:
                result = llm_triage.classify(crash_dict)
            else:
                result = {
                    "classification": "false_positive",
                    "exploitability_score": 1.0,
                    "vulnerability_type": crash_dict["crash_type"],
                    "reasoning": reason,
                }

            evidence_gate = result.get("evidence_gate") or crash_evidence_gate.evaluate(crash_dict)

            # 更新 Crash 记录
            crash.llm_classification = result.get("classification", "uncertain")
            crash.exploitability_score = result.get("exploitability_score", 0.0)
            crash.llm_analysis = result.get("reasoning", "")
            crash.llm_root_cause = result.get("vulnerability_type", "")
            crash.evidence_status = evidence_gate.get("status", "missing")
            crash.evidence_gate_reason = evidence_gate.get("reason")

            # 假设验证闭环：真实漏洞且证据齐全时，回写命中的白/灰盒假设
            if (result.get("classification") == "real_vuln"
                    and evidence_gate.get("passed")):
                task = db.execute(
                    select(Task).where(Task.id == crash.task_id)
                ).scalar_one_or_none()
                if task and task.hypotheses:
                    hypotheses = json.loads(task.hypotheses)
                    matches = hypothesis_builder.match_crash(crash_dict, hypotheses)
                    if matches:
                        task.hypotheses = json.dumps(
                            hypothesis_builder.mark_verified(
                                hypotheses, crash_dict, matches
                            ),
                            ensure_ascii=False,
                        )
                        evidence = dict(crash.evidence or {})
                        evidence["matched_hypotheses"] = matches
                        crash.evidence = evidence

            # 高分且证据齐全的非重复漏洞自动创建报告草稿
            if (result.get("classification") == "real_vuln"
                    and evidence_gate.get("passed")
                    and not crash.duplicate_of
                    and result.get("exploitability_score", 0) >= 7.0):
                report = Report(
                    crash_id=crash_id,
                    task_id=crash.task_id,
                    title=f"[{result.get('vulnerability_type', 'vuln').upper()}] "
                          f"{crash.crash_type}",
                    vuln_summary=result.get("reasoning", ""),
                    exploitability_score=result.get("exploitability_score", 0.0),
                    status="draft",
                )
                db.add(report)

            db.commit()

            return {
                "crash_id": crash_id,
                "classification": crash.llm_classification,
                "exploitability_score": crash.exploitability_score,
            }
    finally:
        engine.dispose()
