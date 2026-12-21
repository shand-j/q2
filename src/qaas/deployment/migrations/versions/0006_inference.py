"""Create PRD-008 inference schema and budget table.

Revision ID: 0006_inference
Revises: 0005_knowledge
Create Date: 2026-12-20
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

from qaas.inference.db import INFERENCE_SCHEMA, ensure_inference_schema_attached

revision = "0006_inference"
down_revision = "0005_knowledge"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Create the inference schema/sidecar and its durable budget table."""
    dialect = op.get_context().dialect.name
    if dialect == "postgresql":
        op.execute(sa.text(f"CREATE SCHEMA IF NOT EXISTS {INFERENCE_SCHEMA}"))
    elif dialect == "sqlite":
        ensure_inference_schema_attached(op.get_bind())
    op.create_table(
        "inference_budgets",
        sa.Column("scope", sa.String(length=32), nullable=False),
        sa.Column("scope_key", sa.String(length=256), nullable=False),
        sa.Column("max_tokens", sa.Integer(), nullable=True),
        sa.Column("max_cost_usd", sa.Float(), nullable=True),
        sa.Column("max_time_seconds", sa.Float(), nullable=True),
        sa.Column("used_tokens", sa.Integer(), server_default="0", nullable=False),
        sa.Column("used_cost_usd", sa.Float(), server_default="0.0", nullable=False),
        sa.Column(
            "used_time_seconds", sa.Float(), server_default="0.0", nullable=False
        ),
        sa.Column("reserved_tokens", sa.Integer(), server_default="0", nullable=False),
        sa.Column(
            "reserved_cost_usd", sa.Float(), server_default="0.0", nullable=False
        ),
        sa.Column(
            "reserved_time_seconds", sa.Float(), server_default="0.0", nullable=False
        ),
        sa.PrimaryKeyConstraint("scope", "scope_key", name="pk_inference_budgets"),
        schema=INFERENCE_SCHEMA,
    )


def downgrade() -> None:
    """Drop the inference budget table, then the schema."""
    if op.get_context().dialect.name == "sqlite":
        ensure_inference_schema_attached(op.get_bind())
    op.drop_table("inference_budgets", schema=INFERENCE_SCHEMA)
    if op.get_context().dialect.name == "postgresql":
        op.execute(sa.text(f"DROP SCHEMA IF EXISTS {INFERENCE_SCHEMA}"))
