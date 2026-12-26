"""P1: task tenant ownership mapping table

Revision ID: 20261226_0002
Revises: 20261226_0001
Create Date: 2026-12-26
"""
from alembic import op
import sqlalchemy as sa

revision = "20261226_0002"
down_revision = "20261226_0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    tables = set(sa.inspect(bind).get_table_names())

    if "task_tenants" not in tables:
        op.create_table(
            "task_tenants",
            sa.Column("task_id", sa.String(length=36), primary_key=True),
            sa.Column("tenant_id", sa.String(length=64), nullable=True, server_default="default"),
            sa.Column("created_at", sa.DateTime(), nullable=True),
        )
        op.create_index("ix_task_tenants_tenant_id", "task_tenants", ["tenant_id"], unique=False)


def downgrade() -> None:
    bind = op.get_bind()
    tables = set(sa.inspect(bind).get_table_names())
    if "task_tenants" in tables:
        op.drop_table("task_tenants")
