"""Initial per-instance deployment metadata baseline.

Revision ID: 0001_instance_baseline
Revises:
Create Date: 2026-12-16
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0001_instance_baseline"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Create the instance deployment metadata table if absent."""
    op.create_table(
        "deployment_instance_metadata",
        sa.Column("instance_id", sa.String(length=128), primary_key=True),
        sa.Column("blueprint_version", sa.String(length=32), nullable=False),
        sa.Column("config_digest", sa.String(length=80), nullable=False),
        sa.Column("schema_revision", sa.String(length=64), nullable=False),
        sa.Column(
            "applied_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
    )


def downgrade() -> None:
    """Drop the instance deployment metadata table."""
    op.drop_table("deployment_instance_metadata")
