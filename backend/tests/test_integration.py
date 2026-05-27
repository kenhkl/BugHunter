"""集成测试 - 使用 SQLite 验证完整 API 功能"""
import os
import sys
import asyncio

# 使用 SQLite 替代 PostgreSQL
os.environ["DATABASE_URL"] = "sqlite+aiosqlite:///test_bughunter.db"
os.environ["DATABASE_URL_SYNC"] = "sqlite:///test_bughunter.db"

import pytest
import pytest_asyncio
from httpx import AsyncClient, ASGITransport
from app.main import app
from app.core.database import engine, Base


@pytest_asyncio.fixture(autouse=True)
async def setup_db():
    """创建并销毁测试数据库"""
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
    await engine.dispose()
    # 清理测试文件
    if os.path.exists("test_bughunter.db"):
        os.remove("test_bughunter.db")


@pytest_asyncio.fixture
async def client():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as c:
        yield c


# ===== 健康检查 =====

@pytest.mark.asyncio
async def test_health(client):
    r = await client.get("/api/health")
    assert r.status_code == 200
    data = r.json()
    assert data["status"] == "ok"
    print(f"  Health: {data}")


@pytest.mark.asyncio
async def test_stats(client):
    r = await client.get("/api/stats")
    assert r.status_code == 200
    data = r.json()
    assert "active_tasks" in data
    assert "total_crashes" in data
    print(f"  Stats: {data}")


# ===== 任务管理 =====

@pytest.mark.asyncio
async def test_task_list(client):
    r = await client.get("/api/tasks")
    assert r.status_code == 200
    data = r.json()
    assert "tasks" in data
    assert "total" in data
    print(f"  Task list: {data['total']} tasks")


# ===== 崩溃管理 =====

@pytest.mark.asyncio
async def test_crash_list(client):
    r = await client.get("/api/crashes", params={"limit": 10})
    assert r.status_code == 200
    data = r.json()
    assert "crashes" in data
    print(f"  Crash list: {data['total']} crashes")


@pytest.mark.asyncio
async def test_crash_classify(client):
    # 需要先创建一个崩溃记录才能分类
    # 这里测试 404 响应（数据库中没有这个崩溃）
    r = await client.post("/api/crashes/classify", json={
        "crash_id": "test-crash-001",
        "classification": "real_vuln",
        "exploitability_adjust": 0,
        "priority": 1,
    })
    assert r.status_code == 404  # 崩溃不存在
    print(f"  Classify (non-existent crash): {r.status_code}")


# ===== 报告管理 =====

@pytest.mark.asyncio
async def test_report_list(client):
    r = await client.get("/api/reports")
    assert r.status_code == 200
    data = r.json()
    assert "reports" in data
    print(f"  Report list: {data['total']} reports")


# ===== Phase 2 接口 =====

@pytest.mark.asyncio
async def test_phase2_status(client):
    r = await client.get("/api/phase2/status")
    assert r.status_code == 200
    data = r.json()
    assert "aflpp" in data
    assert "dynamorio" in data
    assert "rag" in data
    print(f"  Phase 2 status: aflpp={data['aflpp']['available']}, dynamorio={data['dynamorio']['available']}")


@pytest.mark.asyncio
async def test_phase2_rag(client):
    r = await client.get("/api/phase2/rag/stats")
    assert r.status_code == 200
    data = r.json()
    assert "backend" in data
    print(f"  RAG stats: {data}")


@pytest.mark.asyncio
async def test_phase2_diff(client):
    r = await client.get("/api/phase2/diff-test/results")
    assert r.status_code == 200
    data = r.json()
    assert "results" in data
    print(f"  Diff results: {len(data['results'])} results")


@pytest.mark.asyncio
async def test_phase2_dynamorio_status(client):
    r = await client.get("/api/phase2/dynamorio/status")
    assert r.status_code == 200
    data = r.json()
    assert "available" in data
    print(f"  DynamoRIO status: {data}")


# ===== Phase 3 接口 =====

@pytest.mark.asyncio
async def test_phase3_status(client):
    r = await client.get("/api/phase3/status")
    assert r.status_code == 200
    data = r.json()
    assert "angr" in data
    assert "ghidra" in data
    assert "intel_pt" in data
    assert "arm64" in data
    print(f"  Phase 3 status: angr={data['angr']['available']}, ghidra={data['ghidra']['available']}")


@pytest.mark.asyncio
async def test_phase3_intel_pt(client):
    r = await client.get("/api/phase3/intel-pt/status")
    assert r.status_code == 200
    data = r.json()
    assert "intel_pt_available" in data
    print(f"  Intel PT: available={data['intel_pt_available']}, cpu={data.get('cpu_model', 'N/A')}")


@pytest.mark.asyncio
async def test_phase3_arm64_status(client):
    r = await client.get("/api/phase3/arm64/status")
    assert r.status_code == 200
    data = r.json()
    assert "qemu_available" in data
    print(f"  ARM64 status: {data}")


@pytest.mark.asyncio
async def test_phase3_poc_generate(client):
    r = await client.post("/api/phase3/poc/generate", json={
        "crash_id": "test-001",
        "crash_type": "use-after-free",
        "crash_address": "0xffffffff81234567",
        "target_os": "linux",
        "stack_trace": [{"symbol": "do_sys_open", "module": "vmlinux", "offset": "0x123"}],
        "poc_type": "c_source",
    })
    assert r.status_code == 200
    data = r.json()
    assert "code" in data
    assert "confidence" in data
    print(f"  PoC C source: {len(data['code'])} chars, confidence={data['confidence']}")


@pytest.mark.asyncio
async def test_phase3_poc_syzkaller(client):
    r = await client.post("/api/phase3/poc/generate", json={
        "crash_id": "test-002",
        "crash_type": "null-ptr-deref",
        "crash_address": "0x0000000000000000",
        "target_os": "linux",
        "stack_trace": [{"symbol": "vfs_read", "module": "vmlinux", "offset": "0x456"}],
        "poc_type": "syzkaller",
    })
    assert r.status_code == 200
    data = r.json()
    assert "code" in data
    print(f"  PoC syzkaller: {len(data['code'])} chars")


@pytest.mark.asyncio
async def test_phase3_poc_python(client):
    r = await client.post("/api/phase3/poc/generate", json={
        "crash_id": "test-003",
        "crash_type": "buffer-overflow",
        "crash_address": "0xffff888000000000",
        "target_os": "linux",
        "stack_trace": [{"symbol": "copy_from_user", "module": "vmlinux", "offset": "0x789"}],
        "poc_type": "python",
    })
    assert r.status_code == 200
    data = r.json()
    assert "code" in data
    print(f"  PoC python: {len(data['code'])} chars")


# ===== OS 注册表 API =====

@pytest.mark.asyncio
async def test_os_presets(client):
    r = await client.get("/api/tasks/os/presets")
    assert r.status_code == 200
    data = r.json()
    assert "presets" in data
    presets = data["presets"]
    assert len(presets) >= 10
    # 验证包含各类 OS
    os_ids = [p["os_id"] for p in presets]
    assert "linux_6.1" in os_ids
    assert "windows_10" in os_ids
    assert "macos_14" in os_ids
    assert "openeuler_24.03" in os_ids
    print(f"  OS presets: {len(presets)} presets")

@pytest.mark.asyncio
async def test_os_register_custom(client):
    r = await client.post("/api/tasks/os/register", json={
        "os_id": "custom_test_os",
        "display_name": "Custom Test OS",
        "family": "linux",
        "image_path": "/tmp/test.qcow2",
    })
    assert r.status_code == 200
    data = r.json()
    assert data["os_id"] == "custom_test_os"
    print(f"  Registered custom OS: {data['os_id']}")


# ===== API 文档 =====

@pytest.mark.asyncio
async def test_openapi_schema(client):
    r = await client.get("/openapi.json")
    assert r.status_code == 200
    schema = r.json()
    paths = list(schema["paths"].keys())
    print(f"  OpenAPI: {len(paths)} endpoints")

    # 验证关键端点存在
    key_endpoints = [
        "/api/health",
        "/api/stats",
        "/api/tasks",
        "/api/crashes",
        "/api/reports",
        "/api/tasks/os/presets",
        "/api/phase2/status",
        "/api/phase2/rag/stats",
        "/api/phase2/diff-test/results",
        "/api/phase3/status",
        "/api/phase3/poc/generate",
        "/api/phase3/intel-pt/status",
    ]
    for ep in key_endpoints:
        assert ep in paths, f"Missing endpoint: {ep}"
    print(f"  All {len(key_endpoints)} key endpoints verified")
