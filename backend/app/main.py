"""BugHunter FastAPI 主应用"""
import hmac
import json
import logging
from contextlib import asynccontextmanager
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from sqlalchemy import select, func
from app.api.deps import get_tenant_id, tenant_scope_condition
from app.core.config import get_settings
from app.core.database import init_db, engine, async_session
from app.core.security import (
    create_access_token, is_valid_tenant_id, rate_limiter, verify_token,
)
from app.models.audit import AuditLog
from app.models.tenant import TaskTenant
from app.api import tasks, crashes, reports, ws, phase2, phase3, hypotheses

settings = get_settings()
audit_logger = logging.getLogger("bughunter.audit")
MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
PUBLIC_API_PATHS = {"/api/health", "/api/auth/token"}


@asynccontextmanager
async def lifespan(app: FastAPI):
    """应用生命周期管理"""
    await init_db()
    if not settings.bughunter_api_key:
        print(
            "[BugHunter] WARNING: BUGHUNTER_API_KEY 未设置，API 鉴权处于开发放行模式；"
            "生产环境必须设置该环境变量"
        )
    yield
    await engine.dispose()


app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description="AI-Assisted OS Vulnerability Mining Platform",
    lifespan=lifespan,
)

# CORS
origins = [o.strip() for o in settings.cors_origins.split(",")]
app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    """API Key / JWT 鉴权、限流与变更请求审计"""
    path = request.url.path
    header_tenant = request.headers.get("X-Tenant-Id") or settings.default_tenant_id or "default"
    tenant = header_tenant if is_valid_tenant_id(header_tenant) else (settings.default_tenant_id or "default")
    actor = "anonymous"

    if path.startswith("/api/") and path not in PUBLIC_API_PATHS:
        if settings.bughunter_api_key:
            provided = request.headers.get("X-API-Key", "")
            if hmac.compare_digest(provided, settings.bughunter_api_key):
                actor = "api_key"
            else:
                auth_header = request.headers.get("Authorization", "")
                token = (
                    auth_header[7:].strip()
                    if auth_header.lower().startswith("bearer ")
                    else ""
                )
                payload = verify_token(token) if token else None
                if not payload:
                    return JSONResponse(
                        status_code=401,
                        content={"detail": "invalid or missing API key"},
                    )
                actor = f"jwt:{payload.get('sub', 'user')}"

        if settings.rate_limit_per_minute > 0:
            client = request.client.host if request.client else "unknown"
            rate_key = tenant if is_valid_tenant_id(tenant) else client
            if not rate_limiter.allow(rate_key, settings.rate_limit_per_minute):
                return JSONResponse(
                    status_code=429,
                    content={"detail": "rate limit exceeded"},
                )

    response = await call_next(request)

    if (
        settings.audit_log_enabled
        and request.method in MUTATING_METHODS
        and path.startswith("/api/")
    ):
        client_host = request.client.host if request.client else None
        user_agent = request.headers.get("user-agent")
        entry = {
            "tenant_id": tenant,
            "actor": actor,
            "method": request.method,
            "path": path,
            "status_code": response.status_code,
            "client": client_host,
            "user_agent": user_agent,
        }
        audit_logger.info(json.dumps(entry, ensure_ascii=False))
        try:
            async with async_session() as db:
                db.add(AuditLog(
                    tenant_id=tenant,
                    actor=actor[:64],
                    method=request.method,
                    path=path[:512],
                    status_code=response.status_code,
                    client=client_host,
                    user_agent=(user_agent or "")[:256] or None,
                ))
                await db.commit()
        except Exception as exc:
            audit_logger.warning("audit log persist failed: %s", exc)

    return response


# Routes
app.include_router(tasks.router)
app.include_router(crashes.router)
app.include_router(reports.router)
app.include_router(ws.router)
app.include_router(phase2.router)
app.include_router(phase3.router)
app.include_router(hypotheses.router)


class TokenRequest(BaseModel):
    api_key: str


@app.get("/api/health")
async def health_check():
    """健康检查"""
    return {
        "status": "ok",
        "version": settings.app_version,
        "auth_enabled": bool(settings.bughunter_api_key),
    }


@app.post("/api/auth/token")
async def issue_token(req: TokenRequest):
    """用 API Key 换取短期 JWT Bearer Token"""
    if not settings.bughunter_api_key:
        raise HTTPException(status_code=400, detail="API key auth is not enabled")
    if not hmac.compare_digest(req.api_key, settings.bughunter_api_key):
        raise HTTPException(status_code=401, detail="invalid api key")
    token = create_access_token({
        "sub": "api-client",
        "tenant_id": settings.default_tenant_id,
    })
    return {"access_token": token, "token_type": "bearer"}


@app.get("/api/stats")
async def get_stats(tenant_id: str = Depends(get_tenant_id)):
    """获取当前租户的统计"""
    from app.models.task import Task
    from app.models.crash import Crash
    from app.models.report import Report

    scope = tenant_scope_condition(
        tenant_id, TaskTenant.tenant_id, TaskTenant.task_id
    )

    async with async_session() as db:
        # 任务统计
        active_result = await db.execute(
            select(func.count())
            .select_from(Task)
            .outerjoin(TaskTenant, Task.id == TaskTenant.task_id)
            .where(scope, Task.status == "running")
        )
        active_tasks = active_result.scalar() or 0

        # 崩溃统计（通过 task_id 继承租户归属）
        crash_result = await db.execute(
            select(func.count())
            .select_from(Crash)
            .outerjoin(TaskTenant, Crash.task_id == TaskTenant.task_id)
            .where(scope)
        )
        total_crashes = crash_result.scalar() or 0

        high_result = await db.execute(
            select(func.count())
            .select_from(Crash)
            .outerjoin(TaskTenant, Crash.task_id == TaskTenant.task_id)
            .where(scope, Crash.severity == "high")
        )
        high_severity_crashes = high_result.scalar() or 0

        # 报告统计
        report_result = await db.execute(
            select(func.count())
            .select_from(Report)
            .outerjoin(TaskTenant, Report.task_id == TaskTenant.task_id)
            .where(scope)
        )
        total_reports = report_result.scalar() or 0

    return {
        "tenant_id": tenant_id,
        "active_tasks": active_tasks,
        "total_crashes": total_crashes,
        "high_severity_crashes": high_severity_crashes,
        "total_reports": total_reports,
        "vm_pool_available": settings.fuzz_vm_pool_size,
    }
