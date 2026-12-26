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


# ===== 攻击假设 =====

@pytest.mark.asyncio
async def test_hypotheses_generate(client):
    r = await client.post("/api/hypotheses/generate", json={
        "crash": {
            "crash_type": "use-after-free",
            "stack_trace": [{"module": "vmlinux", "symbol": "do_sys_open", "offset": "0x1"}],
        },
        "use_rag": True,
        "cves": [{"cve_id": "CVE-2024-0001", "title": "test", "description": "desc"}],
        "patches": [{
            "title": "fix do_sys_open",
            "target": "do_sys_open",
            "vulnerability_type": "use-after-free",
        }],
    })
    assert r.status_code == 200
    data = r.json()
    assert data["count"] >= 2
    assert all(h["id"] for h in data["hypotheses"])


@pytest.mark.asyncio
async def test_task_hypotheses_update(client):
    from app.core.database import async_session
    from app.models.task import Task

    async with async_session() as db:
        db.add(Task(
            id="task-h-1",
            target_os="linux_6.1",
            target_family="linux",
            scopes='["kernel_driver"]',
            mode="graybox",
            hypotheses="[]",
            status="pending",
        ))
        await db.commit()

    r = await client.post("/api/tasks/task-h-1/hypotheses", json={
        "hypotheses": [{
            "title": "CVE-2024-0001 hypothesis",
            "cve_id": "CVE-2024-0001",
            "source": "cve",
            "confidence": 80,
        }],
    })
    assert r.status_code == 200
    data = r.json()
    assert len(data["hypotheses"]) == 1
    assert data["hypotheses"][0]["id"]

    r2 = await client.get("/api/tasks/task-h-1/hypotheses")
    assert r2.status_code == 200
    assert len(r2.json()["hypotheses"]) == 1

    r3 = await client.post("/api/tasks/task-h-1/hypotheses", json={
        "hypotheses": [],
        "replace": True,
    })
    assert r3.status_code == 400


@pytest.mark.asyncio
async def test_crash_confirm_marks_hypothesis(client):
    import asyncio
    import json
    from sqlalchemy import select
    from app.core.database import async_session
    from app.models.task import Task
    from app.models.crash import Crash
    from app.analysis.hypotheses import hypothesis_builder
    from app.crash.tasks import llm_classify_single

    hypothesis = hypothesis_builder.normalize({
        "title": "ext4 UAF",
        "source": "ghidra",
        "target": "ext4_file_open",
        "vulnerability_type": "use-after-free",
        "confidence": 60,
    })
    async with async_session() as db:
        db.add(Task(
            id="task-loop-1",
            target_os="linux_6.1",
            target_family="linux",
            scopes='["kernel_driver"]',
            mode="graybox",
            hypotheses=json.dumps([hypothesis]),
            status="pending",
        ))
        db.add(Crash(
            id="crash-loop-1",
            task_id="task-loop-1",
            vm_id="vm-1",
            target_os="linux_6.1",
            crash_type="use-after-free",
            stack_trace=[{
                "module": "vmlinux",
                "symbol": "ext4_file_open",
                "offset": "0x1",
            }],
            stack_hash="hash-loop-1",
            registers={},
            poc_code="int main(void) { return 0; }",
            evidence={"raw_log": "KASAN: use-after-free in ext4_file_open"},
            evidence_status="verified",
        ))
        await db.commit()

    result = await asyncio.to_thread(llm_classify_single, "crash-loop-1")
    assert result["classification"] == "real_vuln"

    async with async_session() as db:
        task = (await db.execute(
            select(Task).where(Task.id == "task-loop-1")
        )).scalar_one()
        hypotheses = json.loads(task.hypotheses)
        assert hypotheses[0]["status"] == "confirmed"
        assert hypotheses[0]["confirmed_by"] == "crash-loop-1"
        assert hypotheses[0]["match_score"] >= 0.8


# ===== 鉴权 / 限流 / 多租户 / 审计 =====

@pytest.mark.asyncio
async def test_api_key_and_jwt_auth(client, monkeypatch):
    from app.core.config import get_settings

    settings = get_settings()
    monkeypatch.setattr(settings, "bughunter_api_key", "secret-test-key")

    r = await client.get("/api/health")
    assert r.status_code == 200
    assert r.json()["auth_enabled"] is True

    r = await client.get("/api/tasks")
    assert r.status_code == 401

    r = await client.get("/api/tasks", headers={"X-API-Key": "secret-test-key"})
    assert r.status_code == 200

    ingest_payload = {
        "crash_id": "ingest-1",
        "vm_id": "vm-1",
        "target_os": "linux_6.1",
        "timestamp": "2026-12-26T00:00:00",
        "crash_type": "use-after-free",
        "stack_trace": [{"module": "vmlinux", "offset": "0x1", "symbol": "do_sys_open"}],
        "stack_hash": "hash-ingest-1",
        "registers": {},
        "severity": "high",
    }
    r = await client.post("/api/crashes/ingest", json=ingest_payload)
    assert r.status_code == 401
    r = await client.post(
        "/api/crashes/ingest",
        json=ingest_payload,
        headers={"X-API-Key": "secret-test-key"},
    )
    assert r.status_code == 201
    assert r.json()["status"] == "ack"

    r = await client.post("/api/auth/token", json={"api_key": "secret-test-key"})
    assert r.status_code == 200
    token = r.json()["access_token"]

    r = await client.get("/api/tasks", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200

    r = await client.get("/api/tasks", headers={"Authorization": "Bearer invalid"})
    assert r.status_code == 401


@pytest.mark.asyncio
async def test_rate_limit(client, monkeypatch):
    from app.core.config import get_settings
    from app.core.security import rate_limiter

    settings = get_settings()
    monkeypatch.setattr(settings, "rate_limit_per_minute", 2)
    rate_limiter.reset()
    headers = {"X-Tenant-Id": "rate-tenant"}

    for _ in range(2):
        r = await client.get("/api/stats", headers=headers)
        assert r.status_code == 200
    r = await client.get("/api/stats", headers=headers)
    assert r.status_code == 429
    rate_limiter.reset()


@pytest.mark.asyncio
async def test_tenant_isolation(client):
    from app.core.database import async_session
    from app.models.task import Task
    from app.models.crash import Crash
    from app.models.report import Report
    from app.models.tenant import TaskTenant

    async with async_session() as db:
        db.add(Task(
            id="task-a", target_os="linux_6.1", target_family="linux",
            scopes='["kernel_driver"]', mode="blackbox", hypotheses="[]",
            status="pending",
        ))
        db.add(Task(
            id="task-b", target_os="linux_6.1", target_family="linux",
            scopes='["kernel_driver"]', mode="blackbox", hypotheses="[]",
            status="pending",
        ))
        db.add(TaskTenant(task_id="task-a", tenant_id="tenant-a"))
        db.add(TaskTenant(task_id="task-b", tenant_id="tenant-b"))
        db.add(Crash(
            id="crash-a", task_id="task-a", vm_id="vm-a",
            target_os="linux_6.1", stack_hash="hash-a",
        ))
        db.add(Crash(
            id="crash-b", task_id="task-b", vm_id="vm-b",
            target_os="linux_6.1", stack_hash="hash-b",
        ))
        db.add(Report(
            id="report-a", crash_id="crash-a", task_id="task-a",
            title="Report A", exploitability_score=5.0,
        ))
        db.add(Report(
            id="report-b", crash_id="crash-b", task_id="task-b",
            title="Report B", exploitability_score=5.0,
        ))
        await db.commit()

    headers_a = {"X-Tenant-Id": "tenant-a"}
    headers_b = {"X-Tenant-Id": "tenant-b"}

    r = await client.get("/api/tasks", headers=headers_a)
    assert r.status_code == 200
    assert [t["id"] for t in r.json()["tasks"]] == ["task-a"]
    assert (await client.get("/api/tasks/task-b", headers=headers_a)).status_code == 404
    assert (await client.get("/api/tasks/task-a", headers=headers_b)).status_code == 404

    r = await client.get("/api/crashes", headers=headers_a)
    assert r.status_code == 200
    assert [c["id"] for c in r.json()["crashes"]] == ["crash-a"]
    assert (await client.get("/api/crashes/crash-b", headers=headers_a)).status_code == 404

    r = await client.get("/api/reports", headers=headers_a)
    assert r.status_code == 200
    assert [x["id"] for x in r.json()["reports"]] == ["report-a"]
    assert (await client.get("/api/reports/report-b", headers=headers_a)).status_code == 404

    r = await client.post(
        "/api/tasks/task-b/hypotheses",
        headers=headers_a,
        json={"hypotheses": [{"title": "x", "source": "manual"}]},
    )
    assert r.status_code == 404


@pytest.mark.asyncio
async def test_audit_log_persisted(client):
    from sqlalchemy import select
    from app.core.database import async_session
    from app.models.audit import AuditLog

    r = await client.post(
        "/api/hypotheses/generate",
        headers={"X-Tenant-Id": "tenant-audit"},
        json={
            "use_rag": False,
            "cves": [{"cve_id": "CVE-2024-0001", "title": "test"}],
        },
    )
    assert r.status_code == 200

    async with async_session() as db:
        rows = (await db.execute(select(AuditLog))).scalars().all()
    assert len(rows) == 1
    assert rows[0].method == "POST"
    assert rows[0].path == "/api/hypotheses/generate"
    assert rows[0].tenant_id == "tenant-audit"
    assert rows[0].status_code == 200


# ===== 报告管理 =====

@pytest.mark.asyncio
async def test_report_list(client):
    r = await client.get("/api/reports")
    assert r.status_code == 200
    data = r.json()
    assert "reports" in data
    print(f"  Report list: {data['total']} reports")


@pytest.mark.asyncio
async def test_report_export_content(client):
    import json
    from app.core.database import async_session
    from app.models.task import Task
    from app.models.crash import Crash
    from app.models.report import Report

    async with async_session() as db:
        db.add(Task(
            id="task-export-1",
            target_os="linux_6.1",
            target_family="linux",
            scopes='["kernel_driver"]',
            mode="blackbox",
            hypotheses="[]",
            status="running",
        ))
        db.add(Crash(
            id="crash-export-1",
            task_id="task-export-1",
            vm_id="vm-1",
            target_os="linux_6.1",
            crash_type="use-after-free",
            stack_trace=[{
                "module": "vmlinux",
                "symbol": "ext4_file_open",
                "offset": "0x1",
            }],
            stack_hash="hash-export-0001",
            registers={},
            evidence={"raw_log": "KASAN: use-after-free in ext4_file_open"},
            evidence_status="verified",
            evidence_gate_reason="证据齐全",
            poc_code="int main(void) { return 0; }",
        ))
        db.add(Report(
            id="report-export-1",
            crash_id="crash-export-1",
            task_id="task-export-1",
            title="[EXT4] UAF",
            vuln_summary="use-after-free",
            exploitability_score=7.5,
            status="draft",
        ))
        await db.commit()

    r = await client.post("/api/reports/report-export-1/export", json={"format": "markdown"})
    assert r.status_code == 200
    data = r.json()
    assert data["exported"] is True
    assert "KASAN: use-after-free" in data["export_content"]
    assert data["export_filename"].endswith(".md")

    r2 = await client.post("/api/reports/report-export-1/export", json={"format": "json"})
    assert r2.status_code == 200
    payload = json.loads(r2.json()["export_content"])
    assert payload["crash"]["evidence_status"] == "verified"
    assert payload["crash"]["poc_code"].startswith("int main")

    r3 = await client.post("/api/reports/report-export-1/export", json={"format": "pdf"})
    assert r3.status_code == 400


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
        "/api/hypotheses/generate",
    ]
    for ep in key_endpoints:
        assert ep in paths, f"Missing endpoint: {ep}"
    print(f"  All {len(key_endpoints)} key endpoints verified")
