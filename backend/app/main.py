"""BugHunter FastAPI 主应用"""
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.core.config import get_settings
from app.core.database import init_db, engine
from app.api import tasks, crashes, reports, ws, phase2, phase3

settings = get_settings()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """应用生命周期管理"""
    await init_db()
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

# Routes
app.include_router(tasks.router)
app.include_router(crashes.router)
app.include_router(reports.router)
app.include_router(ws.router)
app.include_router(phase2.router)
app.include_router(phase3.router)


@app.get("/api/health")
async def health_check():
    """健康检查"""
    return {"status": "ok", "version": settings.app_version}


@app.get("/api/stats")
async def get_stats():
    """获取全局统计"""
    return {
        "active_tasks": 0,
        "total_crashes": 0,
        "high_severity_crashes": 0,
        "total_reports": 0,
        "vm_pool_available": settings.fuzz_vm_pool_size,
    }
