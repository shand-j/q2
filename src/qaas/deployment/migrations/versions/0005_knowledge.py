"""Create PRD-007 knowledge schema and all 9 knowledge tables.

Revision ID: 0005_knowledge
Revises: 0004_events
Create Date: 2026-12-20
"""

from __future__ import annotations

from copy import deepcopy
from typing import Any

import sqlalchemy as sa
from alembic import op
from sqlalchemy import Column, Constraint, Table

from qaas.knowledge.db import ensure_knowledge_schema_attached
from qaas.knowledge.models import KNOWLEDGE_SCHEMA, KnowledgeBase

revision = "0005_knowledge"
down_revision = "0004_events"
branch_labels = None
depends_on = None

_KNOWLEDGE_TABLES: tuple[Table, ...] = tuple(
    table
    for table in KnowledgeBase.metadata.sorted_tables
    if table.schema == KNOWLEDGE_SCHEMA
)


def _foreign_key_target(foreign_key: sa.ForeignKeyConstraint) -> list[str]:
    targets: list[str] = []
    for element in foreign_key.elements:
        referred_table = element.column.table
        schema = referred_table.schema or KNOWLEDGE_SCHEMA
        prefix = f"{schema}." if schema else ""
        targets.append(f"{prefix}{referred_table.name}.{element.column.name}")
    return targets


def _table_items(
    table: Table,
) -> tuple[list[Column[Any]], list[Constraint]]:
    columns = [
        Column(
            column.name,
            deepcopy(column.type),
            nullable=column.nullable,
            server_default=(
                str(column.server_default.arg)
                if isinstance(column.server_default, sa.DefaultClause)
                else None
            ),
            autoincrement=column.autoincrement,
            comment=column.comment,
        )
        for column in table.columns
    ]
    constraints: list[Constraint] = []
    if table.primary_key is not None and table.primary_key.columns:
        pk_name = table.primary_key.name
        constraints.append(
            sa.PrimaryKeyConstraint(
                *[col.name for col in table.primary_key.columns],
                name=pk_name if isinstance(pk_name, str) else None,
            )
        )
    for foreign_key in table.foreign_key_constraints:
        constraints.append(
            sa.ForeignKeyConstraint(
                [col.name for col in foreign_key.columns],
                _foreign_key_target(foreign_key),
                name=foreign_key.name,
                ondelete=foreign_key.ondelete,
                onupdate=foreign_key.onupdate,
                deferrable=foreign_key.deferrable,
                initially=foreign_key.initially,
                match=foreign_key.match,
            )
        )
    for constraint in table.constraints:
        if isinstance(constraint, sa.UniqueConstraint):
            constraints.append(
                sa.UniqueConstraint(
                    *[col.name for col in constraint.columns],
                    name=constraint.name,
                    deferrable=constraint.deferrable,
                    initially=constraint.initially,
                )
            )
    for constraint in table.constraints:
        if isinstance(constraint, sa.CheckConstraint) and constraint.name:
            constraints.append(
                sa.CheckConstraint(constraint.sqltext, name=constraint.name)
            )
    return columns, constraints


def upgrade() -> None:
    """Create ``knowledge`` schema/sidecar and tables with exact ORM DDL parity."""
    dialect = op.get_context().dialect.name
    if dialect == "postgresql":
        op.execute(sa.text(f"CREATE SCHEMA IF NOT EXISTS {KNOWLEDGE_SCHEMA}"))
    elif dialect == "sqlite":
        ensure_knowledge_schema_attached(op.get_bind())
    for table in _KNOWLEDGE_TABLES:
        columns, constraints = _table_items(table)
        op.create_table(
            table.name,
            *columns,
            *constraints,
            schema=table.schema,
        )
        for index in table.indexes:
            op.create_index(
                index.name,
                table.name,
                [col.name for col in index.columns],
                schema=table.schema,
                unique=bool(index.unique),
            )


def downgrade() -> None:
    """Drop only the 9 knowledge tables in reverse FK order, then schema."""
    if op.get_context().dialect.name == "sqlite":
        ensure_knowledge_schema_attached(op.get_bind())
    for table in reversed(_KNOWLEDGE_TABLES):
        op.drop_table(table.name, schema=table.schema)
    if op.get_context().dialect.name == "postgresql":
        op.execute(sa.text(f"DROP SCHEMA IF EXISTS {KNOWLEDGE_SCHEMA}"))
