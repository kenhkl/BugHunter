"""崩溃去重 - 基于栈哈希的持久化重复检测"""
from __future__ import annotations

import hashlib


def compute_stack_hash(stack_trace: list | None, fallback: str = "") -> str:
    """根据调用栈计算去重哈希；无栈时使用 fallback"""
    frames = stack_trace or []
    parts = []
    for frame in frames:
        if not isinstance(frame, dict):
            continue
        module = frame.get("module", "")
        symbol = frame.get("symbol", "")
        if module or symbol:
            parts.append(f"{module}:{symbol}")
    if not parts:
        return fallback or ""
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:16]


def find_duplicate_sync(session, crash_cls, task_id: str, stack_hash: str,
                        exclude_id: str | None = None):
    """同步查询同任务同栈哈希的已存在崩溃"""
    if not stack_hash:
        return None
    from sqlalchemy import select

    query = select(crash_cls).where(
        crash_cls.task_id == task_id,
        crash_cls.stack_hash == stack_hash,
    )
    if exclude_id:
        query = query.where(crash_cls.id != exclude_id)
    return session.execute(query.limit(1)).scalar_one_or_none()


async def find_duplicate_async(session, crash_cls, task_id: str, stack_hash: str,
                               exclude_id: str | None = None):
    """异步查询同任务同栈哈希的已存在崩溃"""
    if not stack_hash:
        return None
    from sqlalchemy import select

    query = select(crash_cls).where(
        crash_cls.task_id == task_id,
        crash_cls.stack_hash == stack_hash,
    )
    if exclude_id:
        query = query.where(crash_cls.id != exclude_id)
    result = await session.execute(query.limit(1))
    return result.scalar_one_or_none()
