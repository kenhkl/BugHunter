"""WebSocket 实时推送"""
from fastapi import APIRouter, WebSocket, WebSocketDisconnect
import json
import asyncio

router = APIRouter(prefix="/ws", tags=["websocket"])

# 连接池: {task_id: set[WebSocket]}
connections: dict[str, set[WebSocket]] = {}


@router.websocket("/live/{task_id}")
async def task_live_feed(websocket: WebSocket, task_id: str):
    """订阅任务实时推送（崩溃事件/状态更新/覆盖率）"""
    await websocket.accept()

    if task_id not in connections:
        connections[task_id] = set()
    connections[task_id].add(websocket)

    try:
        while True:
            data = await websocket.receive_text()
            msg = json.loads(data)
            if msg.get("type") == "ping":
                await websocket.send_text(json.dumps({"type": "pong"}))
    except WebSocketDisconnect:
        pass
    finally:
        if task_id in connections:
            connections[task_id].discard(websocket)
            if not connections[task_id]:
                del connections[task_id]


async def broadcast_to_task(task_id: str, message: dict):
    """向订阅了特定任务的客户端广播消息"""
    if task_id in connections:
        dead_ws = set()
        payload = json.dumps(message, default=str)
        for ws in connections[task_id]:
            try:
                await ws.send_text(payload)
            except Exception:
                dead_ws.add(ws)
        connections[task_id] -= dead_ws


async def broadcast_crash_event(task_id: str, crash_data: dict):
    """广播崩溃事件"""
    await broadcast_to_task(task_id, {
        "type": "crash_event",
        "task_id": task_id,
        "data": crash_data,
    })


async def broadcast_task_status(task_id: str, status: str, extra: dict = None):
    """广播任务状态变更"""
    await broadcast_to_task(task_id, {
        "type": "task_status",
        "task_id": task_id,
        "status": status,
        "extra": extra or {},
    })
