"""Filtered full-text and optional hybrid retrieval for PRD-007 (FR-007-06..08).

Metadata filters (task, source revision, environment, classification, validity,
verification state) are applied in SQL *before* ranking. PostgreSQL uses native
``tsvector``/``tsquery`` full-text search; SQLite uses an ephemeral FTS5 BM25
index over the pre-filtered candidate set with a deterministic ``LIKE``/token
fallback behind the exact same interface. Optional hybrid retrieval runs behind
``EmbeddingRoute`` with explicit route approval and index-version lineage, and
fails closed when unconfigured (no external model calls).
"""

from __future__ import annotations

import hashlib
import math
import re
import sqlite3
from collections.abc import Sequence
from typing import Any, Literal, Protocol

from pydantic import Field, model_validator
from sqlalchemy import and_, func, literal, or_, select

from qaas.contracts.canonical import canonical_sha256
from qaas.contracts.common import (
    GIT_REVISION_PATTERN,
    ContractModel,
    DataClassification,
    Identifier,
    JsonInt,
    UtcTimestamp,
    parse_utc_timestamp,
)
from qaas.knowledge.errors import (
    EmbeddingRouteUnavailableError,
    KnowledgeValidationError,
)
from qaas.knowledge.models import (
    InstructionTrust,
    KnowledgeKind,
    KnowledgeRecordRow,
    VerificationState,
)
from qaas.knowledge.stewardship import require_read
from qaas.knowledge.store import (
    KnowledgeStore,
    StoredKnowledgeRecord,
    row_to_stored_record,
)
from qaas.knowledge.telemetry import KnowledgeTelemetry
from qaas.orchestration.api import CallerContext
from qaas.orchestration.models import Clock, SystemClock, deterministic_id

GIT_REVISION_RE = re.compile(GIT_REVISION_PATTERN)
TERM_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.:/@-]*")
CLASSIFICATION_ORDER = {
    DataClassification.SYNTHETIC: 0,
    DataClassification.PUBLIC: 1,
    DataClassification.INTERNAL: 2,
    DataClassification.CONFIDENTIAL: 3,
    DataClassification.RESTRICTED: 4,
}
TRUSTED_KINDS = frozenset({KnowledgeKind.CURATED.value, KnowledgeKind.EPISODIC.value})


def tokenize_terms(text: str) -> list[str]:
    """Extract lowercase identifier/term tokens in deterministic order."""
    return [m.group(0).lower() for m in TERM_RE.finditer(text)]


class RetrievalFilter(ContractModel):
    """Pre-ranking metadata, validity, classification, and stewardship filters."""

    task_id: Identifier | None = None
    task_tags: tuple[str, ...] = ()
    repository: str | None = Field(default=None, min_length=1, max_length=512)
    source_revision: str | None = Field(default=None, min_length=1, max_length=80)
    repository_revisions: tuple[tuple[str, str], ...] = ()
    environment: str | None = Field(default=None, min_length=1, max_length=64)
    max_classification: DataClassification = DataClassification.INTERNAL
    verification_states: tuple[VerificationState, ...] = (VerificationState.VERIFIED,)
    as_of: UtcTimestamp
    exclude_refs: tuple[str, ...] = ()


class RetrievalQuery(ContractModel):
    """Approved evaluation query with deterministic ``query_id`` lineage."""

    text: str = Field(default="", max_length=4096)
    identifiers: tuple[str, ...] = ()
    filters: RetrievalFilter
    mode: Literal["fts", "hybrid"] = "fts"
    ranking_policy: str = Field(default="deterministic-fts-v1", min_length=1)
    embedding_route_id: str | None = None
    limit: JsonInt = Field(default=20, ge=1, le=200)
    query_id: Identifier | None = None

    @model_validator(mode="after")
    def _populate_query_id(self) -> RetrievalQuery:
        if not self.text.strip() and not self.identifiers:
            msg = "retrieval query requires text or at least one identifier"
            raise ValueError(msg)
        if self.query_id is None:
            material = self.model_dump(mode="json", exclude={"query_id"})
            object.__setattr__(
                self,
                "query_id",
                deterministic_id("qaas-retrieval-query-v1", canonical_sha256(material)),
            )
        return self


class RetrievalHit(ContractModel):
    """One ranked knowledge version with citation and explicit trust labels."""

    stored: StoredKnowledgeRecord
    score: float
    fts_score: float
    exact_match: bool
    matched_identifiers: tuple[str, ...]
    trust_label: Literal["trusted", "uncertain"]
    instruction_trust: InstructionTrust
    citation: str
    embedding_route: str | None = None
    embedding_index_version: str | None = None
    semantic_score: float | None = None

    @property
    def is_trusted_instruction(self) -> bool:
        """Return True only for verified steward-authored instructions."""
        return (
            self.trust_label == "trusted"
            and self.instruction_trust == InstructionTrust.STEWARD_AUTHORED
        )


class EmbeddingRoute(Protocol):
    """Optional semantic embedding route behind the retrieval interface (FR-007-07)."""

    route_id: str
    index_version: str
    dimensions: int

    async def embed(self, texts: Sequence[str]) -> list[list[float]]:
        """Embed ``texts`` using an instance-approved route."""
        ...


class UnconfiguredEmbeddingRoute:
    """Default fail-closed route: semantic retrieval is disabled unless approved."""

    route_id = "unconfigured"
    index_version = "none"
    dimensions = 0

    async def embed(self, texts: Sequence[str]) -> list[list[float]]:
        """Always fail closed without making any external model call."""
        raise EmbeddingRouteUnavailableError()


class DeterministicLocalEmbeddingRoute:
    """Offline deterministic hashed bag-of-terms projection for synthetic tests.

    This is a local lexical-hash projection (no network, no model download, no
    client data egress), useful for qualifying hybrid ranking and index-version
    lineage offline. Production semantic routes plug in via ``EmbeddingRoute``.
    """

    def __init__(
        self, *, dimensions: int = 64, index_version: str = "local-hash-v1"
    ) -> None:
        """Initialize a deterministic projection with fixed dimensionality."""
        if dimensions < 8 or dimensions > 4096:
            raise ValueError("dimensions must be between 8 and 4096")
        self.dimensions = dimensions
        self.index_version = index_version
        self.route_id = "local-hash-embedding"

    async def embed(self, texts: Sequence[str]) -> list[list[float]]:
        """Project texts into deterministic L2-normalized vectors."""
        vectors: list[list[float]] = []
        for text in texts:
            vec = [0.0] * self.dimensions
            for term in tokenize_terms(text):
                digest = hashlib.sha256(term.encode("utf-8")).digest()
                bucket = int.from_bytes(digest[:4], "big") % self.dimensions
                sign = 1.0 if digest[4] & 1 else -1.0
                vec[bucket] += sign
            norm = math.sqrt(sum(v * v for v in vec))
            if norm > 0.0:
                vec = [v / norm for v in vec]
            vectors.append(vec)
        return vectors


class ApprovedEmbeddingRoute:
    """Instance-scoped approval wrapper enforcing engagement and route identity."""

    def __init__(
        self,
        inner: EmbeddingRoute,
        *,
        approved_instance_id: str,
        route_id: str,
        index_version: str,
    ) -> None:
        """Bind an embedding route to one approved engagement instance."""
        self.inner = inner
        self.approved_instance_id = approved_instance_id
        self.route_id = route_id
        self.index_version = index_version
        self.dimensions = inner.dimensions

    async def embed_for_instance(
        self, instance_id: str, texts: Sequence[str]
    ) -> list[list[float]]:
        """Embed only when ``instance_id`` matches the approved engagement."""
        if instance_id != self.approved_instance_id:
            raise EmbeddingRouteUnavailableError(
                "embedding route is not approved for this engagement instance"
            )
        return await self.inner.embed(texts)

    async def embed(self, texts: Sequence[str]) -> list[list[float]]:
        """Fail closed unless called through ``embed_for_instance``."""
        raise EmbeddingRouteUnavailableError(
            "approved embedding route requires instance-scoped invocation"
        )


def cosine_similarity(a: Sequence[float], b: Sequence[float]) -> float:
    """Return cosine similarity in ``[-1, 1]`` for equal-length vectors."""
    if len(a) != len(b) or not a:
        raise KnowledgeValidationError("embedding vector dimension mismatch")
    dot = sum(x * y for x, y in zip(a, b, strict=True))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return dot / (na * nb)


def escape_like(value: str) -> str:
    r"""Escape ``\``, ``%``, and ``_`` for SQL ``LIKE ... ESCAPE '\'``."""
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _repo_sql_clause(repo: str) -> Any:
    prov_source = KnowledgeRecordRow.provenance[0]["source"].as_string()
    pattern = f"repo://{escape_like(repo)}/%"
    return or_(
        KnowledgeRecordRow.repository == repo,
        KnowledgeRecordRow.source_object_uri.like(pattern, escape="\\"),
        prov_source == repo,
        prov_source.like(pattern, escape="\\"),
    )


def _revision_sql_clause(rev: str) -> Any:
    prov_version = KnowledgeRecordRow.provenance[0]["source_version"].as_string()
    return or_(
        KnowledgeRecordRow.revision == rev,
        KnowledgeRecordRow.source_object_digest == rev,
        KnowledgeRecordRow.content_sha256 == rev,
        prov_version == rev,
        and_(
            KnowledgeRecordRow.revision.is_(None),
            KnowledgeRecordRow.source_object_digest.is_(None),
            func.coalesce(func.length(prov_version), 0) != 40,
        ),
    )


def _extract_repo_and_git_rev(
    stored: StoredKnowledgeRecord,
) -> tuple[str | None, str | None]:
    rec = stored.record
    content = stored.content
    prov = rec.provenance[0]
    repo = content.repository
    if repo is None and prov.source.startswith("repo://"):
        remainder = prov.source[len("repo://") :]
        parts = remainder.split("/")
        if len(parts) >= 2:
            repo = "/".join(parts[:2])
    if repo is None and "/" in prov.source and "://" not in prov.source:
        repo = prov.source
    git_rev = content.revision
    if git_rev is None and GIT_REVISION_RE.match(prov.source_version):
        git_rev = prov.source_version
    return repo, git_rev


def record_matches_filter(
    stored: StoredKnowledgeRecord,
    f: RetrievalFilter,
    *,
    as_of_ts: float,
    check_verification: bool = True,
) -> str | None:
    """Return ``None`` when ``stored`` passes every metadata filter, else a reason."""
    rec = stored.record
    content = stored.content
    if (
        CLASSIFICATION_ORDER[rec.classification]
        > CLASSIFICATION_ORDER[f.max_classification]
    ):
        return "classification_exceeds_ceiling"
    if check_verification and rec.verification_state not in {
        s.value for s in f.verification_states
    }:
        return "verification_state_excluded"
    if parse_utc_timestamp(rec.valid_from).timestamp() > as_of_ts:
        return "not_yet_valid"
    if rec.valid_to and parse_utc_timestamp(rec.valid_to).timestamp() <= as_of_ts:
        return "outside_validity_window"
    if f.environment is not None and content.environment not in (None, f.environment):
        return "environment_mismatch"
    if f.task_id is not None and content.task_id not in (None, f.task_id):
        return "task_mismatch"
    if f.task_tags and not set(f.task_tags).issubset(set(content.task_tags)):
        return "task_tags_mismatch"
    repo, git_rev = _extract_repo_and_git_rev(stored)
    if f.repository is not None and repo not in (None, f.repository):
        return "repository_mismatch"
    if (
        f.source_revision is not None
        and git_rev is not None
        and git_rev != f.source_revision
        and content.source_object_digest != f.source_revision
        and stored.content_sha256 != f.source_revision
    ):
        return "revision_mismatch"
    if f.repository_revisions:
        allowed_repos = {r for r, _ in f.repository_revisions}
        if repo is not None and repo not in allowed_repos:
            return "repository_mismatch"
        if git_rev is not None:
            allowed_revs = {rev for r, rev in f.repository_revisions if r == repo}
            if (
                git_rev not in allowed_revs
                and content.source_object_digest not in allowed_revs
                and stored.content_sha256 not in allowed_revs
            ):
                return "revision_mismatch"
    return None


def classify_trust(
    stored: StoredKnowledgeRecord,
    *,
    as_of_ts: float,
    contradicted: bool = False,
) -> Literal["trusted", "uncertain"]:
    """Label a record as trusted current fact or explicitly uncertain (NFR-007-02)."""
    rec = stored.record
    if rec.verification_state != VerificationState.VERIFIED.value:
        return "uncertain"
    if rec.knowledge_kind not in TRUSTED_KINDS:
        return "uncertain"
    if contradicted:
        return "uncertain"
    if parse_utc_timestamp(rec.valid_from).timestamp() > as_of_ts:
        return "uncertain"
    if rec.valid_to and parse_utc_timestamp(rec.valid_to).timestamp() <= as_of_ts:
        return "uncertain"
    return "trusted"


class KnowledgeRetriever:
    """Metadata-first full-text and optional hybrid retriever."""

    def __init__(
        self,
        store: KnowledgeStore,
        *,
        embedding_route: EmbeddingRoute | None = None,
        telemetry: KnowledgeTelemetry | None = None,
        clock: Clock | None = None,
        sqlite_fts: Literal["auto", "fts5", "like"] = "auto",
    ) -> None:
        """Bind the retriever to the store and an optional approved embedding route."""
        self.store = store
        self.embedding_route = embedding_route
        self.telemetry = telemetry or KnowledgeTelemetry.noop()
        self.clock = clock or SystemClock()
        self.sqlite_fts = sqlite_fts

    async def retrieve(
        self, caller: CallerContext, query: RetrievalQuery
    ) -> list[RetrievalHit]:
        """Filter by metadata in SQL, then rank by FTS (and optional hybrid score)."""
        require_read(caller, caller.instance_id)
        instance_id = caller.instance_id
        route: EmbeddingRoute | ApprovedEmbeddingRoute | None = None
        if query.mode == "hybrid":
            if self.embedding_route is None:
                raise EmbeddingRouteUnavailableError()
            if (
                query.embedding_route_id is not None
                and query.embedding_route_id != self.embedding_route.route_id
            ):
                raise EmbeddingRouteUnavailableError(
                    "requested embedding route does not match configured route"
                )
            route = self.embedding_route
            if (
                isinstance(route, ApprovedEmbeddingRoute)
                and route.approved_instance_id != instance_id
            ):
                raise EmbeddingRouteUnavailableError(
                    "embedding route is not approved for this engagement instance"
                )
        as_of_ts = parse_utc_timestamp(query.filters.as_of).timestamp()
        excluded = set(query.filters.exclude_refs)
        terms = list(
            dict.fromkeys(
                tokenize_terms(query.text)
                + [tok for ident in query.identifiers for tok in tokenize_terms(ident)]
            )
        )

        with self.telemetry.span(
            "qaas.knowledge.retrieve",
            {
                "instance_id": instance_id,
                "retrieval_query_id": query.query_id or "",
                "ranking_policy": query.ranking_policy,
                "embedding_route": route.route_id if route is not None else "none",
                "embedding_index_version": (
                    route.index_version if route is not None else "none"
                ),
            },
        ):
            async with self.store.session_factory() as session:
                dialect = session.bind.dialect.name if session.bind is not None else ""
                stmt = self._metadata_stmt(instance_id, query, as_of_ts)
                if dialect == "postgresql" and query.text.strip():
                    rows, fts_scores = await self._pg_fts(session, stmt, query.text)
                else:
                    result = await session.scalars(stmt.limit(2000))
                    rows = list(result.all())
                    fts_scores = self._sqlite_rank(rows, query.text, terms)
                contradicted_ids = await self._open_contradiction_ids(
                    session, instance_id
                )
                stale_count = await session.scalar(
                    select(func.count(KnowledgeRecordRow.knowledge_id)).where(
                        KnowledgeRecordRow.instance_id == instance_id,
                        KnowledgeRecordRow.valid_to_ts.is_not(None),
                        KnowledgeRecordRow.valid_to_ts <= as_of_ts,
                    )
                )

            candidates: list[tuple[KnowledgeRecordRow, float]] = []
            for row, fts_score in zip(rows, fts_scores, strict=True):
                if f"{row.knowledge_id}@{row.version}" in excluded:
                    continue
                if query.filters.task_tags and not set(
                    query.filters.task_tags
                ).issubset(set(row.task_tags or ())):
                    continue
                candidates.append((row, fts_score))

            for _ in range(int(stale_count or 0)):
                self.telemetry.record_stale_selection(
                    knowledge_id="expired", reason="valid_to_elapsed"
                )

            semantic_scores: dict[tuple[str, int], float] = {}
            if route is not None:
                vectors = await self._route_embed(route, instance_id, [query.text])
                stored_vectors = await self.store.list_embeddings(
                    instance_id,
                    route_id=route.route_id,
                    index_version=route.index_version,
                )
                missing = [
                    (row, idx)
                    for idx, (row, _) in enumerate(candidates)
                    if (row.knowledge_id, row.version) not in stored_vectors
                ]
                computed: dict[tuple[str, int], list[float]] = {}
                if missing:
                    texts = [f"{r.title}\n{r.content_text}" for r, _ in missing]
                    vecs = await self._route_embed(route, instance_id, texts)
                    for (r, _), vec in zip(missing, vecs, strict=True):
                        computed[(r.knowledge_id, r.version)] = vec
                qvec = vectors[0]
                for row, _ in candidates:
                    key = (row.knowledge_id, row.version)
                    candidate_vec = stored_vectors.get(key) or computed.get(key)
                    if candidate_vec is not None:
                        semantic_scores[key] = cosine_similarity(qvec, candidate_vec)

            hits: list[RetrievalHit] = []
            max_fts = max((abs(s) for _, s in candidates), default=0.0)
            for row, raw_fts in candidates:
                stored = row_to_stored_record(row)
                norm_fts = (raw_fts / max_fts) if max_fts > 0 else 0.0
                matched = self._matched_identifiers(row, query, terms)
                exact_bonus = 0.0
                for ident in matched:
                    exact_bonus += 5.0
                    if ident.lower() in row.title.lower():
                        exact_bonus += 2.0
                stewardship_bonus = (
                    0.25
                    if row.verification_state == VerificationState.VERIFIED.value
                    and row.knowledge_kind in TRUSTED_KINDS
                    else 0.0
                )
                sem_score = semantic_scores.get((row.knowledge_id, row.version))
                if route is not None:
                    score = (
                        0.6 * norm_fts
                        + 0.4 * max(0.0, sem_score or 0.0)
                        + exact_bonus
                        + stewardship_bonus
                    )
                else:
                    score = norm_fts + exact_bonus + stewardship_bonus
                trust = classify_trust(
                    stored,
                    as_of_ts=as_of_ts,
                    contradicted=row.knowledge_id in contradicted_ids,
                )
                hits.append(
                    RetrievalHit(
                        stored=stored,
                        score=round(score, 9),
                        fts_score=round(raw_fts, 9),
                        exact_match=bool(matched),
                        matched_identifiers=tuple(matched),
                        trust_label=trust,
                        instruction_trust=InstructionTrust(row.instruction_trust),
                        citation=stored.citation,
                        embedding_route=route.route_id if route is not None else None,
                        embedding_index_version=(
                            route.index_version if route is not None else None
                        ),
                        semantic_score=(
                            round(sem_score, 9) if sem_score is not None else None
                        ),
                    )
                )
                if row.verification_state == VerificationState.UNVERIFIED.value:
                    age = max(
                        0.0,
                        as_of_ts - parse_utc_timestamp(row.observed_at).timestamp(),
                    )
                    self.telemetry.record_candidate_aging(
                        knowledge_id=row.knowledge_id,
                        knowledge_version=row.version,
                        age_seconds=age,
                    )
            hits.sort(
                key=lambda h: (
                    -h.score,
                    h.stored.record.knowledge_id,
                    -h.stored.record.version,
                )
            )
            return hits[: query.limit]

    async def _route_embed(
        self,
        route: EmbeddingRoute | ApprovedEmbeddingRoute,
        instance_id: str,
        texts: list[str],
    ) -> list[list[float]]:
        if isinstance(route, ApprovedEmbeddingRoute):
            return await route.embed_for_instance(instance_id, texts)
        return await route.embed(texts)

    @staticmethod
    def _metadata_stmt(instance_id: str, query: RetrievalQuery, as_of_ts: float) -> Any:
        f = query.filters
        allowed_classes = [
            c.value
            for c, rank in CLASSIFICATION_ORDER.items()
            if rank <= CLASSIFICATION_ORDER[f.max_classification]
        ]
        stmt = select(KnowledgeRecordRow).where(
            KnowledgeRecordRow.instance_id == instance_id,
            KnowledgeRecordRow.verification_state.in_(
                [s.value for s in f.verification_states]
            ),
            KnowledgeRecordRow.valid_from_ts <= as_of_ts,
            or_(
                KnowledgeRecordRow.valid_to_ts.is_(None),
                KnowledgeRecordRow.valid_to_ts > as_of_ts,
            ),
            KnowledgeRecordRow.classification.in_(allowed_classes),
        )
        if (
            VerificationState.VERIFIED in f.verification_states
            and VerificationState.SUPERSEDED not in f.verification_states
        ):
            newer_vr = KnowledgeRecordRow.__table__.alias("newer_vr")
            newer_verified = (
                select(newer_vr.c.version)
                .where(
                    newer_vr.c.instance_id == KnowledgeRecordRow.instance_id,
                    newer_vr.c.knowledge_id == KnowledgeRecordRow.knowledge_id,
                    newer_vr.c.version > KnowledgeRecordRow.version,
                    newer_vr.c.verification_state == VerificationState.VERIFIED.value,
                )
                .exists()
            )
            stmt = stmt.where(~newer_verified)
        if f.repository_revisions:
            stmt = stmt.where(
                or_(
                    *(
                        and_(_repo_sql_clause(repo), _revision_sql_clause(rev))
                        for repo, rev in f.repository_revisions
                    )
                )
            )
        else:
            if f.repository is not None:
                stmt = stmt.where(_repo_sql_clause(f.repository))
            if f.source_revision is not None:
                stmt = stmt.where(_revision_sql_clause(f.source_revision))
        if f.environment is not None:
            stmt = stmt.where(
                or_(
                    KnowledgeRecordRow.environment == f.environment,
                    KnowledgeRecordRow.environment.is_(None),
                )
            )
        if f.task_id is not None:
            stmt = stmt.where(
                or_(
                    KnowledgeRecordRow.task_id == f.task_id,
                    KnowledgeRecordRow.task_id.is_(None),
                )
            )
        return stmt.order_by(
            KnowledgeRecordRow.knowledge_id, KnowledgeRecordRow.version.desc()
        )

    @staticmethod
    async def _pg_fts(
        session: Any, stmt: Any, text: str
    ) -> tuple[list[KnowledgeRecordRow], list[float]]:
        doc = func.to_tsvector(
            literal("english"),
            func.coalesce(KnowledgeRecordRow.title, "")
            + literal(" ")
            + func.coalesce(KnowledgeRecordRow.content_text, ""),
        )
        ts_query = func.plainto_tsquery(literal("english"), literal(text))
        rank = func.ts_rank_cd(doc, ts_query)
        matched_stmt = stmt.add_columns(rank).where(doc.op("@@")(ts_query)).limit(2000)
        result = await session.execute(matched_stmt)
        pairs = result.all()
        return [row for row, _ in pairs], [float(score) for _, score in pairs]

    def _sqlite_rank(
        self, rows: list[KnowledgeRecordRow], text: str, terms: list[str]
    ) -> list[float]:
        if not rows:
            return []
        use_fts5 = self.sqlite_fts in ("auto", "fts5")
        if use_fts5 and text.strip():
            try:
                return self._fts5_rank(rows, text)
            except sqlite3.OperationalError:
                if self.sqlite_fts == "fts5":
                    raise
        return self._like_rank(rows, terms)

    @staticmethod
    def _fts5_rank(rows: list[KnowledgeRecordRow], text: str) -> list[float]:
        terms = tokenize_terms(text)
        if not terms:
            return [0.0] * len(rows)
        match_expr = " OR ".join(f'"{t.replace(chr(34), "")}"' for t in terms)
        conn = sqlite3.connect(":memory:")
        try:
            conn.execute(
                "CREATE VIRTUAL TABLE fts USING fts5(title, body, tokenize='unicode61')"
            )
            conn.executemany(
                "INSERT INTO fts(rowid, title, body) VALUES (?, ?, ?)",
                [(idx, row.title, row.content_text) for idx, row in enumerate(rows)],
            )
            scores = [0.0] * len(rows)
            for rowid, bm25 in conn.execute(
                "SELECT rowid, bm25(fts, 4.0, 1.0) FROM fts WHERE fts MATCH ?",
                (match_expr,),
            ):
                scores[int(rowid)] = max(0.0, -float(bm25))
            return scores
        finally:
            conn.close()

    @staticmethod
    def _like_rank(rows: list[KnowledgeRecordRow], terms: list[str]) -> list[float]:
        scores: list[float] = []
        for row in rows:
            title_tokens = set(tokenize_terms(row.title))
            body_tokens = tokenize_terms(row.content_text)
            if not terms:
                scores.append(0.0)
                continue
            title_hits = sum(1 for t in terms if t in title_tokens)
            body_hits = sum(body_tokens.count(t) for t in terms)
            length_norm = 1.0 + math.log1p(len(body_tokens))
            scores.append((3.0 * title_hits + body_hits) / length_norm)
        return scores

    @staticmethod
    def _matched_identifiers(
        row: KnowledgeRecordRow, query: RetrievalQuery, terms: list[str]
    ) -> list[str]:
        haystacks = [
            row.title.lower(),
            row.content_text.lower(),
            (row.record_key or "").lower(),
            row.knowledge_id.lower(),
        ]
        matched: list[str] = []
        for ident in query.identifiers:
            needle = ident.strip().lower()
            if not needle:
                continue
            if any(needle in h for h in haystacks):
                matched.append(ident)
        for term in terms:
            if (
                (any(ch in term for ch in "-_:/.") or term.isdigit())
                and any(term in h for h in haystacks)
                and term not in matched
            ):
                matched.append(term)
        return matched

    @staticmethod
    async def _open_contradiction_ids(session: Any, instance_id: str) -> set[str]:
        from qaas.knowledge.models import (
            ContradictionStatus,
            KnowledgeLinkRow,
            RelationshipType,
        )

        rows = (
            await session.execute(
                select(
                    KnowledgeLinkRow.src_knowledge_id,
                    KnowledgeLinkRow.dst_knowledge_id,
                ).where(
                    KnowledgeLinkRow.instance_id == instance_id,
                    KnowledgeLinkRow.relationship == RelationshipType.CONTRADICTS.value,
                    KnowledgeLinkRow.resolution_status
                    == ContradictionStatus.OPEN.value,
                    KnowledgeLinkRow.steward_endorsed.is_(True),
                )
            )
        ).all()
        ids: set[str] = set()
        for src, dst in rows:
            ids.add(src)
            ids.add(dst)
        return ids


__all__ = [
    "ApprovedEmbeddingRoute",
    "DeterministicLocalEmbeddingRoute",
    "EmbeddingRoute",
    "KnowledgeRetriever",
    "RetrievalFilter",
    "RetrievalHit",
    "RetrievalQuery",
    "UnconfiguredEmbeddingRoute",
    "classify_trust",
    "cosine_similarity",
    "escape_like",
    "record_matches_filter",
    "tokenize_terms",
]
