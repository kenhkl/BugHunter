"""全局配置管理"""
from pydantic_settings import BaseSettings
from functools import lru_cache


class Settings(BaseSettings):
    # App
    app_name: str = "BugHunter"
    app_version: str = "0.1.0"
    debug: bool = False
    secret_key: str = "change-me-in-production-use-a-random-string"

    # Security / Multi-tenant / Audit
    bughunter_api_key: str = ""
    default_tenant_id: str = "default"
    rate_limit_per_minute: int = 0
    audit_log_enabled: bool = True

    # Database
    database_url: str = "postgresql+asyncpg://bughunter:bughunter@localhost:5432/bughunter"
    database_url_sync: str = "postgresql+psycopg2://bughunter:bughunter@localhost:5432/bughunter"

    # Redis
    redis_url: str = "redis://localhost:6379/0"
    celery_broker_url: str = "redis://localhost:6379/1"
    celery_result_backend: str = "redis://localhost:6379/2"

    # MinIO
    minio_endpoint: str = "localhost:9000"
    minio_access_key: str = "minioadmin"
    minio_secret_key: str = "minioadmin"
    minio_bucket: str = "bughunter"
    minio_secure: bool = False

    # LLM - OpenAI (兼容 MiMo 等 OpenAI 格式 API)
    openai_api_key: str = ""
    openai_base_url: str = ""  # 自定义 API 端点，留空使用默认 OpenAI
    openai_model: str = "gpt-4o"

    # LLM - Anthropic
    anthropic_api_key: str = ""
    anthropic_model: str = "claude-sonnet-4-20250514"

    # LLM - Local
    local_llm_url: str = ""
    local_llm_model: str = "Qwen2-72B"

    # Fuzzing
    fuzz_vm_pool_size: int = 4
    fuzz_default_duration_hours: int = 6
    syzkaller_path: str = "/opt/syzkaller"

    # Fuzzing - Phase 2
    aflpp_path: str = "/opt/AFLplusplus"
    dynamorio_path: str = "/opt/dynamorio"

    # VM
    libvirt_uri: str = "qemu:///system"
    vm_base_image_dir: str = "/var/lib/bughunter/images"

    # RAG / Vector DB - Phase 2
    milvus_uri: str = "http://localhost:19530"
    nvd_api_key: str = ""

    # Binary Analysis - Phase 3
    ghidra_path: str = "/opt/ghidra"
    ghidra_scripts_dir: str = ""

    # CORS
    cors_origins: str = "http://localhost:5173,http://localhost:3000"

    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"


@lru_cache()
def get_settings() -> Settings:
    return Settings()
