"""API 公共依赖"""
from fastapi import Header, HTTPException
from sqlalchemy import or_

from app.core.config import get_settings
from app.core.security import is_valid_tenant_id


def get_tenant_id(
    x_tenant_id: str | None = Header(default=None, alias="X-Tenant-Id"),
) -> str:
    """解析租户 ID 并校验格式；缺省使用默认租户"""
    settings = get_settings()
    tenant = (x_tenant_id or settings.default_tenant_id or "default").strip()
    if not is_valid_tenant_id(tenant):
        raise HTTPException(status_code=400, detail="invalid X-Tenant-Id")
    return tenant


def tenant_scope_condition(tenant_id: str, tenant_col, mapping_task_col):
    """查询条件：匹配已有租户映射；旧数据无映射时归属 default 租户"""
    default_tenant = get_settings().default_tenant_id or "default"
    if tenant_id == default_tenant:
        return or_(tenant_col == tenant_id, mapping_task_col.is_(None))
    return tenant_col == tenant_id
