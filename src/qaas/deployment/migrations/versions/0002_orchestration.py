"""Create PRD-003 durable orchestration tables, constraints, and indexes.

Revision ID: 0002_orchestration
Revises: 0001_instance_baseline
Create Date: 2026-12-18
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0002_orchestration"
down_revision = "0001_instance_baseline"
branch_labels = None
depends_on = None

_ORCHESTRATION_TABLES = (
    "orchestration_audit",
    "orchestration_waits",
    "orchestration_credentials",
    "orchestration_shards",
    "orchestration_side_effects",
    "orchestration_transitions",
    "orchestration_submissions",
    "orchestration_runs",
)


def upgrade() -> None:
    """Create all ``orchestration_*`` tables matching ``qaas.orchestration.db``."""
    op.create_table(
        "orchestration_runs",
        sa.Column("instance_id", sa.String(length=64), primary_key=True),
        sa.Column("run_id", sa.String(length=64), primary_key=True),
        sa.Column("intent_id", sa.String(length=64), nullable=False),
        sa.Column("event_id", sa.String(length=64), nullable=True),
        sa.Column("idempotency_key", sa.String(length=256), nullable=False),
        sa.Column("state", sa.String(length=32), nullable=False),
        sa.Column("policy_version", sa.String(length=64), nullable=False),
        sa.Column("input_digest", sa.String(length=80), nullable=False),
        sa.Column("run_spec", sa.JSON(), nullable=False),
        sa.Column("created_by", sa.String(length=256), nullable=False),
        sa.Column("causation_id", sa.String(length=256), nullable=False),
        sa.Column("created_at", sa.String(length=40), nullable=False),
        sa.Column("updated_at", sa.String(length=40), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("attempt", sa.Integer(), nullable=False),
        sa.Column("dormant", sa.Boolean(), nullable=False),
        sa.Column("dormant_reason", sa.Text(), nullable=True),
        sa.Column("cancel_requested", sa.Boolean(), nullable=False),
        sa.Column("cancellation_reason", sa.Text(), nullable=True),
        sa.Column("cancelled_by", sa.String(length=256), nullable=True),
        sa.Column("cancel_persisted_at", sa.String(length=40), nullable=True),
        sa.Column("cancel_persisted_monotonic", sa.Float(), nullable=True),
        sa.Column("cancel_observed_monotonic", sa.Float(), nullable=True),
        sa.Column("cancel_term_grace_seconds", sa.Float(), nullable=True),
        sa.UniqueConstraint(
            "instance_id",
            "intent_id",
            "idempotency_key",
            name="uq_orchestration_runs_intent_key",
        ),
    )
    op.create_index(
        "ix_orchestration_runs_instance_state",
        "orchestration_runs",
        ["instance_id", "state"],
    )

    op.create_table(
        "orchestration_submissions",
        sa.Column("submission_id", sa.String(length=64), primary_key=True),
        sa.Column("instance_id", sa.String(length=64), nullable=False),
        sa.Column("intent_id", sa.String(length=64), nullable=False),
        sa.Column("idempotency_key", sa.String(length=256), nullable=False),
        sa.Column("run_id", sa.String(length=64), nullable=False),
        sa.Column("submitted_by", sa.String(length=256), nullable=False),
        sa.Column("request_sha256", sa.String(length=80), nullable=False),
        sa.Column("submitted_at", sa.String(length=40), nullable=False),
        sa.Column("is_duplicate", sa.Boolean(), nullable=False),
        sa.ForeignKeyConstraint(
            ["instance_id", "run_id"],
            ["orchestration_runs.instance_id", "orchestration_runs.run_id"],
        ),
    )
    op.create_index(
        "ix_orchestration_submissions_run",
        "orchestration_submissions",
        ["instance_id", "run_id"],
    )

    op.create_table(
        "orchestration_transitions",
        sa.Column("instance_id", sa.String(length=64), primary_key=True),
        sa.Column("run_id", sa.String(length=64), primary_key=True),
        sa.Column("sequence", sa.Integer(), primary_key=True),
        sa.Column("transition_id", sa.String(length=64), nullable=False),
        sa.Column("from_state", sa.String(length=32), nullable=False),
        sa.Column("to_state", sa.String(length=32), nullable=False),
        sa.Column("guard", sa.String(length=128), nullable=False),
        sa.Column("actor", sa.String(length=128), nullable=False),
        sa.Column("causation_id", sa.String(length=256), nullable=False),
        sa.Column("policy_version", sa.String(length=64), nullable=False),
        sa.Column("input_digest", sa.String(length=80), nullable=False),
        sa.Column("occurred_at", sa.String(length=40), nullable=False),
        sa.ForeignKeyConstraint(
            ["instance_id", "run_id"],
            ["orchestration_runs.instance_id", "orchestration_runs.run_id"],
        ),
    )

    op.create_table(
        "orchestration_side_effects",
        sa.Column("instance_id", sa.String(length=64), primary_key=True),
        sa.Column("effect_id", sa.String(length=64), primary_key=True),
        sa.Column("run_id", sa.String(length=64), nullable=False),
        sa.Column("kind", sa.String(length=48), nullable=False),
        sa.Column("owner", sa.String(length=32), nullable=False),
        sa.Column("activity_name", sa.String(length=128), nullable=False),
        sa.Column("strategy", sa.String(length=48), nullable=False),
        sa.Column("attempt", sa.Integer(), nullable=False),
        sa.Column("shard_key", sa.String(length=128), nullable=False),
        sa.Column("idempotency_key", sa.String(length=256), nullable=False),
        sa.Column("identity", sa.JSON(), nullable=False),
        sa.Column("request_sha256", sa.String(length=80), nullable=False),
        sa.Column("state", sa.String(length=32), nullable=False),
        sa.Column("previous_effect_id", sa.String(length=64), nullable=True),
        sa.Column("provider_handle", sa.String(length=256), nullable=True),
        sa.Column("result", sa.JSON(), nullable=True),
        sa.Column("error", sa.JSON(), nullable=True),
        sa.Column("lease_expires_at", sa.String(length=40), nullable=True),
        sa.Column("created_at", sa.String(length=40), nullable=False),
        sa.Column("updated_at", sa.String(length=40), nullable=False),
        sa.Column("reconciled_at", sa.String(length=40), nullable=True),
        sa.Column("reconcile_attempts", sa.Integer(), nullable=False),
        sa.Column("history", sa.JSON(), nullable=False),
        sa.UniqueConstraint(
            "instance_id",
            "run_id",
            "attempt",
            "shard_key",
            "kind",
            "idempotency_key",
            name="uq_orchestration_side_effects_identity",
        ),
    )
    op.create_index(
        "ix_orchestration_side_effects_state",
        "orchestration_side_effects",
        ["instance_id", "state"],
    )

    op.create_table(
        "orchestration_shards",
        sa.Column("instance_id", sa.String(length=64), primary_key=True),
        sa.Column("run_id", sa.String(length=64), primary_key=True),
        sa.Column("attempt", sa.Integer(), primary_key=True),
        sa.Column("shard_id", sa.String(length=80), primary_key=True),
        sa.Column("ordinal", sa.Integer(), nullable=False),
        sa.Column("total", sa.Integer(), nullable=False),
        sa.Column("idempotency_key", sa.String(length=256), nullable=False),
        sa.Column("phase", sa.String(length=32), nullable=False),
        sa.Column("sandbox_vm_id", sa.String(length=256), nullable=True),
        sa.Column("command_handle", sa.String(length=256), nullable=True),
        sa.Column("credential_id", sa.String(length=64), nullable=True),
        sa.Column("evidence_refs", sa.JSON(), nullable=False),
        sa.Column("classification", sa.String(length=48), nullable=True),
        sa.Column("failure_signature", sa.Text(), nullable=True),
        sa.Column("repair_iteration", sa.Integer(), nullable=False),
        sa.Column("cleanup_stats", sa.JSON(), nullable=False),
        sa.Column("provisioned_at", sa.String(length=40), nullable=True),
        sa.Column("updated_at", sa.String(length=40), nullable=False),
    )

    op.create_table(
        "orchestration_credentials",
        sa.Column("credential_id", sa.String(length=64), primary_key=True),
        sa.Column("instance_id", sa.String(length=64), primary_key=True),
        sa.Column("run_id", sa.String(length=64), nullable=False),
        sa.Column("shard_id", sa.String(length=128), nullable=False),
        sa.Column("audience", sa.String(length=256), nullable=False),
        sa.Column("secret_ref", sa.String(length=512), nullable=False),
        sa.Column("issued_at", sa.String(length=40), nullable=False),
        sa.Column("expires_at", sa.String(length=40), nullable=False),
        sa.Column("revoked_at", sa.String(length=40), nullable=True),
    )
    op.create_index(
        "ix_orchestration_credentials_run",
        "orchestration_credentials",
        ["instance_id", "run_id"],
    )

    op.create_table(
        "orchestration_waits",
        sa.Column("wait_id", sa.String(length=64), primary_key=True),
        sa.Column("instance_id", sa.String(length=64), nullable=False),
        sa.Column("run_id", sa.String(length=64), nullable=False),
        sa.Column("kind", sa.String(length=32), nullable=False),
        sa.Column("opened_at", sa.String(length=40), nullable=False),
        sa.Column("deadline_at", sa.String(length=40), nullable=False),
        sa.Column("on_timeout", sa.String(length=32), nullable=False),
        sa.Column("resume_state", sa.String(length=32), nullable=False),
        sa.Column("resolved_at", sa.String(length=40), nullable=True),
        sa.Column("resolution", sa.String(length=256), nullable=True),
        sa.Column("decided_by", sa.String(length=256), nullable=True),
        sa.Column("resources_released", sa.Boolean(), nullable=False),
    )
    op.create_index(
        "ix_orchestration_waits_run",
        "orchestration_waits",
        ["instance_id", "run_id"],
    )

    op.create_table(
        "orchestration_audit",
        sa.Column("instance_id", sa.String(length=64), primary_key=True),
        sa.Column("sequence", sa.Integer(), primary_key=True),
        sa.Column("audit_id", sa.String(length=64), nullable=False),
        sa.Column("actor", sa.String(length=256), nullable=False),
        sa.Column("roles", sa.JSON(), nullable=False),
        sa.Column("action", sa.String(length=128), nullable=False),
        sa.Column("target_id", sa.String(length=128), nullable=False),
        sa.Column("outcome", sa.String(length=32), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("request_digest", sa.String(length=80), nullable=False),
        sa.Column("previous_digest", sa.String(length=80), nullable=True),
        sa.Column("record_digest", sa.String(length=80), nullable=False),
        sa.Column("occurred_at", sa.String(length=40), nullable=False),
    )


def downgrade() -> None:
    """Drop only the ``orchestration_*`` tables in reverse dependency order."""
    for table_name in _ORCHESTRATION_TABLES:
        op.drop_table(table_name)
