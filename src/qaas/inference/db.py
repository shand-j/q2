"""SQLAlchemy 2.0 async database store for PRD-008 inference budgets."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from sqlalchemy import (
    Connection,
    Float,
    Integer,
    MetaData,
    String,
    event,
    select,
)
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.engine import URL, make_url
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.pool import StaticPool

from qaas.inference.budget import BudgetSnapshot, BudgetStore
from qaas.inference.errors import BudgetExceededError
from qaas.inference.models import BudgetCeilings, BudgetScope

INFERENCE_SCHEMA = "inference"

NAMING_CONVENTION = {
    "ix": "ix_%(table_name)s_%(column_0_name)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


class InferenceBase(DeclarativeBase):
    """Declarative base for all PRD-008 tables in the ``inference`` schema."""

    metadata = MetaData(schema=INFERENCE_SCHEMA, naming_convention=NAMING_CONVENTION)


def inference_sidecar_target(url: URL) -> str | None:
    """Return the attached SQLite sidecar target for ``inference`` or ``None`` on PG."""
    if not url.drivername.startswith("sqlite"):
        return None
    database = url.database
    if not database or database == ":memory:" or database.startswith("file:"):
        return ":memory:"
    return str(Path(database).expanduser().resolve()) + ".inference"


def attach_inference_dbapi(dbapi_conn: Any, target: str) -> None:
    """Attach the SQLite ``inference`` sidecar and enable FK enforcement."""
    cursor = dbapi_conn.cursor()
    try:
        cursor.execute("PRAGMA database_list")
        attached = {row[1] for row in cursor.fetchall()}
        if INFERENCE_SCHEMA not in attached:
            escaped = target.replace("'", "''")
            cursor.execute(f"ATTACH DATABASE '{escaped}' AS {INFERENCE_SCHEMA}")
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA busy_timeout=15000")
    finally:
        cursor.close()


def ensure_inference_schema_attached(connection: Connection) -> None:
    """Ensure ``inference`` is attached on a synchronous SQLite connection (Alembic)."""
    if connection.dialect.name != "sqlite":
        return
    rows = connection.exec_driver_sql("PRAGMA database_list").all()
    attached = {row[1] for row in rows}
    if INFERENCE_SCHEMA in attached:
        return
    target = inference_sidecar_target(connection.engine.url) or ":memory:"
    escaped = target.replace("'", "''")
    connection.exec_driver_sql(f"ATTACH DATABASE '{escaped}' AS {INFERENCE_SCHEMA}")
    connection.exec_driver_sql("PRAGMA foreign_keys=ON")


def build_inference_async_engine(url: str | URL, **kwargs: Any) -> AsyncEngine:
    """Create an async engine with the ``inference`` schema attached.

    PostgreSQL uses the native ``inference`` schema on ``qaas_app``. SQLite file
    databases attach ``<resolved_main_db>.inference``; in-memory SQLite uses a
    ``StaticPool`` so every session shares the same attached ``:memory:`` schema.
    """
    parsed = make_url(url) if isinstance(url, str) else url
    if parsed.drivername in ("sqlite", "sqlite+pysqlite"):
        parsed = parsed.set(drivername="sqlite+aiosqlite")
    elif parsed.drivername in ("postgres", "postgresql", "postgresql+psycopg2"):
        parsed = parsed.set(drivername="postgresql+asyncpg")
    target = inference_sidecar_target(parsed)
    engine_kwargs = dict(kwargs)
    if parsed.drivername.startswith("sqlite"):
        engine_kwargs.setdefault("pool_size", 2)
        engine_kwargs.setdefault("max_overflow", 0)
        engine_kwargs.setdefault(
            "connect_args", {"check_same_thread": False, "timeout": 15}
        )
    if target == ":memory:":
        engine_kwargs.pop("pool_size", None)
        engine_kwargs.pop("max_overflow", None)
        engine_kwargs.setdefault("poolclass", StaticPool)
    engine = create_async_engine(parsed, pool_pre_ping=True, **engine_kwargs)
    if target is not None:

        @event.listens_for(engine.sync_engine, "connect")
        def _on_connect(dbapi_conn: Any, _record: Any) -> None:
            attach_inference_dbapi(dbapi_conn, target)

    return engine


def build_inference_session_factory(
    engine: AsyncEngine,
) -> async_sessionmaker[AsyncSession]:
    """Build an ``AsyncSession`` factory with ``expire_on_commit=False``."""
    return async_sessionmaker(engine, expire_on_commit=False)


class InferenceBudgetRow(InferenceBase):
    """Durable budget bucket for one (scope, scope_key) pair."""

    __tablename__ = "inference_budgets"

    scope: Mapped[str] = mapped_column(String(32), primary_key=True)
    scope_key: Mapped[str] = mapped_column(String(256), primary_key=True)
    max_tokens: Mapped[int | None] = mapped_column(Integer, nullable=True)
    max_cost_usd: Mapped[float | None] = mapped_column(Float, nullable=True)
    max_time_seconds: Mapped[float | None] = mapped_column(Float, nullable=True)
    used_tokens: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    used_cost_usd: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    used_time_seconds: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    reserved_tokens: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    reserved_cost_usd: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    reserved_time_seconds: Mapped[float] = mapped_column(
        Float, default=0.0, nullable=False
    )

    def to_snapshot(self) -> BudgetSnapshot:
        """Return a ``BudgetSnapshot`` view of this row."""
        return BudgetSnapshot(
            scope=BudgetScope(self.scope),
            scope_key=self.scope_key,
            max_tokens=self.max_tokens,
            max_cost_usd=self.max_cost_usd,
            max_time_seconds=self.max_time_seconds,
            used_tokens=self.used_tokens,
            used_cost_usd=self.used_cost_usd,
            used_time_seconds=self.used_time_seconds,
            reserved_tokens=self.reserved_tokens,
            reserved_cost_usd=self.reserved_cost_usd,
            reserved_time_seconds=self.reserved_time_seconds,
        )

    @staticmethod
    def from_scope_key(
        scope: BudgetScope, scope_key: str, ceilings: BudgetCeilings | None
    ) -> InferenceBudgetRow:
        """Create a fresh row for a scope that does not yet exist."""
        return InferenceBudgetRow(
            scope=scope.value,
            scope_key=scope_key,
            max_tokens=ceilings.max_tokens if ceilings else None,
            max_cost_usd=ceilings.max_cost_usd if ceilings else None,
            max_time_seconds=ceilings.max_time_seconds if ceilings else None,
        )


class SqlAlchemyBudgetStore(BudgetStore):
    """PostgreSQL/SQLite-backed atomic budget store for multi-process adapters."""

    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        self._sessions = session_factory

    @staticmethod
    def _apply_ceilings(
        row: InferenceBudgetRow, ceilings: BudgetCeilings | None
    ) -> None:
        if ceilings is None:
            return
        # Allow explicit ``None`` ceiling values to clear previously set ceilings.
        row.max_tokens = ceilings.max_tokens
        row.max_cost_usd = ceilings.max_cost_usd
        row.max_time_seconds = ceilings.max_time_seconds

    @staticmethod
    def _available(
        row: InferenceBudgetRow,
    ) -> tuple[int | None, float | None, float | None]:
        available_tokens = (
            None
            if row.max_tokens is None
            else max(0, row.max_tokens - row.used_tokens - row.reserved_tokens)
        )
        available_cost = (
            None
            if row.max_cost_usd is None
            else max(
                0.0,
                row.max_cost_usd - row.used_cost_usd - row.reserved_cost_usd,
            )
        )
        available_time = (
            None
            if row.max_time_seconds is None
            else max(
                0.0,
                row.max_time_seconds
                - row.used_time_seconds
                - row.reserved_time_seconds,
            )
        )
        return available_tokens, available_cost, available_time

    async def _get_row_for_update(
        self,
        session: AsyncSession,
        scope: BudgetScope,
        scope_key: str,
        ceilings: BudgetCeilings | None,
    ) -> InferenceBudgetRow:
        """Load or create a budget row with row-level locking.

        Uses an upsert so concurrent callers racing to insert the same row do
        not fail with an integrity error.
        """
        stmt = (
            select(InferenceBudgetRow)
            .where(
                InferenceBudgetRow.scope == scope.value,
                InferenceBudgetRow.scope_key == scope_key,
            )
            .with_for_update()
        )
        row = (await session.execute(stmt)).scalar_one_or_none()
        if row is not None:
            self._apply_ceilings(row, ceilings)
            return row

        new_row = InferenceBudgetRow.from_scope_key(scope, scope_key, ceilings)
        values = {
            k: v for k, v in new_row.__dict__.items() if k != "_sa_instance_state"
        }
        dialect = session.bind.dialect.name if session.bind else "sqlite"
        insert_cls = pg_insert if dialect == "postgresql" else sqlite_insert
        await session.execute(
            insert_cls(InferenceBudgetRow)
            .values(**values)
            .on_conflict_do_nothing(index_elements=["scope", "scope_key"])
        )
        row = (
            await session.execute(
                select(InferenceBudgetRow)
                .where(
                    InferenceBudgetRow.scope == scope.value,
                    InferenceBudgetRow.scope_key == scope_key,
                )
                .with_for_update()
            )
        ).scalar_one()
        self._apply_ceilings(row, ceilings)
        return row

    async def reserve(
        self,
        scope: BudgetScope,
        scope_key: str,
        *,
        tokens: int,
        cost_usd: float,
        time_seconds: float,
        ceilings: BudgetCeilings | None,
    ) -> BudgetSnapshot:
        """Reserve estimated usage for a single scope."""
        async with self._sessions() as session, session.begin():
            row = await self._get_row_for_update(session, scope, scope_key, ceilings)
            self._reserve_in_memory(row, tokens, cost_usd, time_seconds)
            return row.to_snapshot()

    async def reserve_multi(
        self,
        reservations: list[
            tuple[BudgetScope, str, BudgetCeilings | None, int, float, float]
        ],
    ) -> list[BudgetSnapshot]:
        """Reserve all scopes atomically; roll back on any denial.

        Rollback is one-level: only reservations made by this call are undone.
        The enclosing SQLAlchemy transaction aborts on the first denial, so
        reservations committed by other calls, tasks, or scopes are not touched.
        """
        async with self._sessions() as session, session.begin():
            snapshots: list[BudgetSnapshot] = []
            for (
                scope,
                scope_key,
                ceilings,
                tokens,
                cost_usd,
                time_seconds,
            ) in reservations:
                row = await self._get_row_for_update(
                    session, scope, scope_key, ceilings
                )
                self._reserve_in_memory(row, tokens, cost_usd, time_seconds)
                snapshots.append(row.to_snapshot())
            return snapshots

    @staticmethod
    def _reserve_in_memory(
        row: InferenceBudgetRow,
        tokens: int,
        cost_usd: float,
        time_seconds: float,
    ) -> None:
        available_tokens, available_cost, available_time = (
            SqlAlchemyBudgetStore._available(row)
        )
        if available_tokens is not None and tokens > available_tokens:
            raise BudgetExceededError(
                f"{row.scope}:{row.scope_key} token budget exhausted "
                f"(need {tokens}, available {available_tokens})"
            )
        if available_cost is not None and cost_usd > available_cost:
            raise BudgetExceededError(
                f"{row.scope}:{row.scope_key} cost budget exhausted "
                f"(need {cost_usd:.6f}, available {available_cost:.6f})"
            )
        if available_time is not None and time_seconds > available_time:
            raise BudgetExceededError(
                f"{row.scope}:{row.scope_key} time budget exhausted "
                f"(need {time_seconds:.3f}, available {available_time:.3f})"
            )
        row.reserved_tokens += tokens
        row.reserved_cost_usd += cost_usd
        row.reserved_time_seconds += time_seconds

    async def reconcile(
        self,
        scope: BudgetScope,
        scope_key: str,
        *,
        reserved_tokens: int,
        reserved_cost_usd: float,
        reserved_time_seconds: float,
        actual_tokens: int,
        actual_cost_usd: float,
        actual_time_seconds: float,
        ceilings: BudgetCeilings | None,
    ) -> BudgetSnapshot:
        """Release a reservation and commit actual usage transactionally."""
        async with self._sessions() as session, session.begin():
            row = await self._get_row_for_update(session, scope, scope_key, ceilings)
            row.reserved_tokens = max(0, row.reserved_tokens - reserved_tokens)
            row.reserved_cost_usd = max(0.0, row.reserved_cost_usd - reserved_cost_usd)
            row.reserved_time_seconds = max(
                0.0, row.reserved_time_seconds - reserved_time_seconds
            )
            additional_tokens = max(0, actual_tokens - reserved_tokens)
            additional_cost = max(0.0, actual_cost_usd - reserved_cost_usd)
            additional_time = max(0.0, actual_time_seconds - reserved_time_seconds)
            available_tokens, available_cost, available_time = self._available(row)
            if available_tokens is not None and additional_tokens > available_tokens:
                raise BudgetExceededError(
                    f"{row.scope}:{row.scope_key} actual tokens exceed budget "
                    f"(additional {additional_tokens}, "
                    f"available {available_tokens})"
                )
            if available_cost is not None and additional_cost > available_cost:
                raise BudgetExceededError(
                    f"{row.scope}:{row.scope_key} actual cost exceeds budget "
                    f"(additional {additional_cost:.6f}, "
                    f"available {available_cost:.6f})"
                )
            if available_time is not None and additional_time > available_time:
                raise BudgetExceededError(
                    f"{row.scope}:{row.scope_key} actual time exceeds budget "
                    f"(additional {additional_time:.3f}, "
                    f"available {available_time:.3f})"
                )
            row.used_tokens += actual_tokens
            row.used_cost_usd += actual_cost_usd
            row.used_time_seconds += actual_time_seconds
            return row.to_snapshot()

    async def release(
        self,
        scope: BudgetScope,
        scope_key: str,
        *,
        reserved_tokens: int,
        reserved_cost_usd: float,
        reserved_time_seconds: float,
    ) -> BudgetSnapshot:
        """Release a reservation without committing usage (rollback helper)."""
        async with self._sessions() as session, session.begin():
            row = await self._get_row_for_update(session, scope, scope_key, None)
            row.reserved_tokens = max(0, row.reserved_tokens - reserved_tokens)
            row.reserved_cost_usd = max(0.0, row.reserved_cost_usd - reserved_cost_usd)
            row.reserved_time_seconds = max(
                0.0, row.reserved_time_seconds - reserved_time_seconds
            )
            return row.to_snapshot()

    async def snapshot(self, scope: BudgetScope, scope_key: str) -> BudgetSnapshot:
        """Return the current budget snapshot for a scope."""
        async with self._sessions() as session:
            row = await session.get(InferenceBudgetRow, (scope.value, scope_key))
            if row is None:
                return BudgetSnapshot(scope=scope, scope_key=scope_key)
            return row.to_snapshot()


__all__ = [
    "INFERENCE_SCHEMA",
    "InferenceBase",
    "InferenceBudgetRow",
    "SqlAlchemyBudgetStore",
    "attach_inference_dbapi",
    "build_inference_async_engine",
    "build_inference_session_factory",
    "ensure_inference_schema_attached",
    "inference_sidecar_target",
]
