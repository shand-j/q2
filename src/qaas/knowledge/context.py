"""Deterministic, token-budgeted ContextBundle assembly (FR-007-08..10, NFR-007-02).

Every emitted ``ContextBundle`` is pinned to exact record versions and 40-hex
source revisions, carries canonical source citations, surfaces unresolved
contradictions, material omissions (token budget, record caps, and partial,
failed, stale, or never-run connectors), and labels every non-verified or
contradicted entry ``uncertain``. Repository-ingested instructions remain
``untrusted_data`` and are never promoted to trusted instructions.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any, Literal

from pydantic import Field

from qaas.contracts.canonical import canonical_sha256
from qaas.contracts.common import (
    CONTRACT_VERSION,
    ContractModel,
    DataClassification,
    Identifier,
    JsonInt,
    UtcTimestamp,
    parse_utc_timestamp,
)
from qaas.contracts.models import (
    ContextBundle,
    ContextContradiction,
    ContextKnowledgeRef,
    KnowledgeProvenance,
    KnowledgeRecord,
    OmittedContext,
    SourceObject,
    SourceRevision,
)
from qaas.knowledge.connectors import (
    ConnectorHealth,
    ConnectorKind,
    ConnectorSpec,
    collect_ingestion_health,
    evaluate_connector_health,
)
from qaas.knowledge.errors import (
    CrossInstanceKnowledgeError,
    KnowledgeNotFoundError,
    KnowledgeValidationError,
)
from qaas.knowledge.models import (
    IngestionHealthStatus,
    InstructionTrust,
    KnowledgeKind,
    VerificationState,
)
from qaas.knowledge.retrieval import (
    KnowledgeRetriever,
    RetrievalFilter,
    RetrievalQuery,
    record_matches_filter,
)
from qaas.knowledge.stewardship import require_read
from qaas.knowledge.store import (
    KnowledgeRef,
    KnowledgeStore,
    StoredKnowledgeRecord,
    context_bundle_to_wire,
)
from qaas.knowledge.telemetry import KnowledgeTelemetry
from qaas.orchestration.api import CallerContext
from qaas.orchestration.models import Clock, SystemClock, deterministic_id


def estimate_tokens(text: str) -> int:
    """Estimate tokens deterministically at 4 UTF-8 bytes per token (min 1)."""
    if not text:
        return 0
    return max(1, (len(text.encode("utf-8")) + 3) // 4)


def compute_context_bundle_sha256(bundle: ContextBundle) -> str:
    """Compute canonical SHA-256 over a ContextBundle excluding ``bundle_sha256``."""
    unsigned = {
        key: value
        for key, value in context_bundle_to_wire(bundle).items()
        if key != "bundle_sha256"
    }
    return canonical_sha256(unsigned)


class ContextAssemblyRequest(ContractModel):
    """Task-scoped inputs fixing revision, budget, filters, and evaluation time."""

    instance_id: Identifier
    task_id: Identifier
    query: str = Field(min_length=1, max_length=4096)
    identifiers: tuple[str, ...] = ()
    source_revisions: list[SourceRevision] = Field(min_length=1)
    token_budget: JsonInt = Field(ge=0)
    environment: str | None = Field(default=None, min_length=1, max_length=64)
    task_tags: tuple[str, ...] = ()
    max_classification: DataClassification = DataClassification.INTERNAL
    include_uncertain: bool = True
    mode: Literal["fts", "hybrid"] = "fts"
    embedding_route_id: str | None = None
    as_of: UtcTimestamp | None = None
    connector_specs: tuple[ConnectorSpec, ...] = ()
    required_connector_ids: tuple[str, ...] = ()
    pinned_refs: tuple[str, ...] = ()
    max_records: JsonInt = Field(default=32, ge=1, le=256)
    ranking_policy: str = Field(default="deterministic-fts-v1", min_length=1)


class ContextEntry(ContractModel):
    """One minimized record version selected into a ContextBundle."""

    knowledge_id: Identifier
    version: JsonInt = Field(ge=1)
    ref: str
    title: str
    content_text: str
    trust_label: Literal["trusted", "uncertain"]
    instruction_trust: InstructionTrust
    verification_state: VerificationState
    knowledge_kind: KnowledgeKind
    citation: str
    provenance: tuple[KnowledgeProvenance, ...]
    valid_from: UtcTimestamp
    valid_to: UtcTimestamp | None
    source_objects: tuple[SourceObject, ...] = ()
    token_count: JsonInt = Field(ge=0)
    score: float
    pinned: bool = False
    matched_identifiers: tuple[str, ...] = ()
    embedding_index_version: str | None = None


class AssembledContext(ContractModel):
    """Immutable ContextBundle plus minimized entries, health, and trust labels."""

    bundle: ContextBundle
    entries: tuple[ContextEntry, ...]
    ingestion_health: tuple[ConnectorHealth, ...]
    uncertain_record_refs: tuple[str, ...]
    total_tokens: JsonInt = Field(ge=0)
    trusted_instructions: tuple[str, ...] = ()


class HistoricalEntryExplanation(ContractModel):
    """Resolution of a historical ContextBundle entry against preserved versions."""

    ref: str
    found: bool
    verification_state_at_assembly: VerificationState
    current_verification_state: VerificationState | None
    superseded_by: str | None
    citation: str
    content_text: str
    provenance: tuple[KnowledgeProvenance, ...]


class HistoricalBundleExplanation(ContractModel):
    """Explainability view of an old-run ContextBundle after later corrections."""

    bundle: ContextBundle
    entries: tuple[HistoricalEntryExplanation, ...]
    health_snapshot: tuple[ConnectorHealth, ...]


def _connector_kind(value: str | None) -> ConnectorKind:
    if value == "repository":
        return "repository"
    if value == "issue":
        return "issue"
    if value == "deployment":
        return "deployment"
    if value == "observability":
        return "observability"
    return "test_history"


def parse_record_ref(ref: str) -> KnowledgeRef:
    """Parse ``<knowledge_id>@<version>`` into a ``KnowledgeRef``."""
    if "@" not in ref:
        raise KnowledgeValidationError(
            f"invalid record ref {ref!r}: expected id@version"
        )
    kid, _, raw_ver = ref.rpartition("@")
    if not raw_ver.isdigit() or int(raw_ver) < 1:
        raise KnowledgeValidationError(f"invalid version in record ref {ref!r}")
    return KnowledgeRef(knowledge_id=kid, version=int(raw_ver))


class ContextAssembler:
    """Assembles reproducible, digest-bound ContextBundles for one instance."""

    def __init__(
        self,
        store: KnowledgeStore,
        retriever: KnowledgeRetriever,
        *,
        clock: Clock | None = None,
        telemetry: KnowledgeTelemetry | None = None,
    ) -> None:
        """Bind the assembler to the store, retriever, clock, and telemetry."""
        self.store = store
        self.retriever = retriever
        self.clock = clock or SystemClock()
        self.telemetry = telemetry or KnowledgeTelemetry.noop()

    async def assemble(
        self, caller: CallerContext, request: ContextAssemblyRequest
    ) -> AssembledContext:
        """Assemble a deterministic ContextBundle bounded by ``token_budget``."""
        require_read(caller, request.instance_id)
        for rev in request.source_revisions:
            if rev.instance_id and rev.instance_id != request.instance_id:
                raise CrossInstanceKnowledgeError(
                    "source revision belongs to another engagement instance"
                )
        as_of = request.as_of or self.clock.now_iso()
        pinned_revision = self._single_revision(request.source_revisions)

        with self.telemetry.span(
            "qaas.knowledge.context.assemble",
            {
                "instance_id": request.instance_id,
                "task_id": request.task_id,
                "ranking_policy": request.ranking_policy,
                "embedding_route": request.embedding_route_id or "none",
            },
        ):
            health = await self._collect_health(caller, request, as_of)
            omitted: list[OmittedContext] = []
            for h in health:
                if h.status != IngestionHealthStatus.HEALTHY:
                    omitted.append(
                        OmittedContext(
                            scope=f"connector:{h.connector_id}",
                            reason=f"ingestion_{h.status.value}:{h.detail}",
                        )
                    )
                    if h.stale:
                        self.telemetry.record_stale_selection(
                            knowledge_id=f"connector:{h.connector_id}",
                            reason="stale_checkpoint",
                        )

            ordered_candidates: list[ContextEntry] = []
            seen_refs: set[str] = set()
            as_of_ts = parse_utc_timestamp(as_of).timestamp()
            repo_rev_pairs = tuple(
                (r.repository, r.revision) for r in request.source_revisions
            )

            fetch_limit = max(request.max_records * 4, 64)
            base_filter = RetrievalFilter(
                task_id=request.task_id,
                task_tags=request.task_tags,
                repository=(
                    request.source_revisions[0].repository
                    if len(request.source_revisions) == 1
                    else None
                ),
                source_revision=pinned_revision,
                repository_revisions=repo_rev_pairs,
                environment=request.environment,
                max_classification=request.max_classification,
                verification_states=(VerificationState.VERIFIED,),
                as_of=as_of,
                exclude_refs=tuple(seen_refs),
            )
            verified_hits = await self.retriever.retrieve(
                caller,
                RetrievalQuery(
                    text=request.query,
                    identifiers=request.identifiers,
                    filters=base_filter,
                    mode=request.mode,
                    ranking_policy=request.ranking_policy,
                    embedding_route_id=request.embedding_route_id,
                    limit=fetch_limit,
                ),
            )
            hit_map = {h.stored.ref: h for h in verified_hits}
            if request.include_uncertain:
                uncertain_filter = base_filter.model_copy(
                    update={
                        "verification_states": (
                            VerificationState.UNVERIFIED,
                            VerificationState.DISPUTED,
                        ),
                        "exclude_refs": tuple(seen_refs | set(hit_map)),
                    }
                )
                uncertain_hits = await self.retriever.retrieve(
                    caller,
                    RetrievalQuery(
                        text=request.query,
                        identifiers=request.identifiers,
                        filters=uncertain_filter,
                        mode=request.mode,
                        ranking_policy=request.ranking_policy,
                        embedding_route_id=request.embedding_route_id,
                        limit=fetch_limit,
                    ),
                )
                for uhit in uncertain_hits:
                    hit_map[uhit.stored.ref] = uhit

            pinned_filter = base_filter.model_copy(
                update={
                    "verification_states": (
                        (
                            VerificationState.VERIFIED,
                            VerificationState.UNVERIFIED,
                            VerificationState.DISPUTED,
                            VerificationState.SUPERSEDED,
                        )
                        if request.include_uncertain
                        else (VerificationState.VERIFIED,)
                    )
                }
            )
            pinned_entries: list[tuple[ContextEntry, KnowledgeRecord]] = []
            for raw_ref in sorted(set(request.pinned_refs)):
                pinned_ref = parse_record_ref(raw_ref)
                stored = await self.store.get_record(
                    caller,
                    request.instance_id,
                    pinned_ref.knowledge_id,
                    pinned_ref.version,
                )
                if stored is None:
                    omitted.append(
                        OmittedContext(
                            scope=f"knowledge:{raw_ref}",
                            reason="pinned_record_not_found",
                        )
                    )
                    continue
                filter_reason = record_matches_filter(
                    stored, pinned_filter, as_of_ts=as_of_ts
                )
                if filter_reason is not None:
                    omitted.append(
                        OmittedContext(
                            scope=f"knowledge:{raw_ref}",
                            reason=f"pinned_record_filtered:{filter_reason}",
                        )
                    )
                    continue
                entry = self._build_entry(
                    stored,
                    trust="uncertain",
                    score=0.0,
                    pinned=True,
                    matched=(),
                    embedding_index_version=None,
                )
                pinned_entries.append((entry, stored.record))
                seen_refs.add(entry.ref)

            candidate_refs = seen_refs | set(hit_map)
            contradictions, contradicted_ids = await self._collect_contradictions(
                caller, request.instance_id, base_filter, candidate_refs, as_of_ts
            )

            for entry, pinned_rec in pinned_entries:
                is_contradicted = entry.knowledge_id in contradicted_ids
                trust = self._trust_for(pinned_rec, as_of, is_contradicted)
                ordered_candidates.append(
                    entry.model_copy(update={"trust_label": trust})
                )

            ranked_refs = sorted(
                hit_map,
                key=lambda r: (
                    -hit_map[r].score,
                    hit_map[r].stored.record.knowledge_id,
                    -hit_map[r].stored.record.version,
                ),
            )
            for ref in ranked_refs:
                if ref in seen_refs:
                    continue
                hit = hit_map[ref]
                is_contradicted = hit.stored.record.knowledge_id in contradicted_ids
                trust = "uncertain" if is_contradicted else hit.trust_label
                entry = self._build_entry(
                    hit.stored,
                    trust=trust,
                    score=hit.score,
                    pinned=False,
                    matched=hit.matched_identifiers,
                    embedding_index_version=hit.embedding_index_version,
                )
                ordered_candidates.append(entry)
                seen_refs.add(ref)

            selected: list[ContextEntry] = []
            remaining = request.token_budget
            for entry in ordered_candidates:
                if len(selected) >= request.max_records:
                    omitted.append(
                        OmittedContext(
                            scope=f"knowledge:{entry.ref}",
                            reason="max_records_exceeded",
                        )
                    )
                    continue
                if entry.token_count > remaining:
                    omitted.append(
                        OmittedContext(
                            scope=f"knowledge:{entry.ref}",
                            reason=(
                                "pinned_record_exceeds_token_budget"
                                if entry.pinned
                                else "token_budget_exceeded"
                            ),
                        )
                    )
                    continue
                selected.append(entry)
                remaining -= entry.token_count

            bundle = self._build_bundle(
                request=request,
                as_of=as_of,
                selected=selected,
                contradictions=contradictions,
                omitted=omitted,
            )
            await self.store.save_context_bundle(
                bundle,
                entries=[e.model_dump(mode="json") for e in selected],
                health_snapshot=[h.model_dump(mode="json") for h in health],
            )
            total_tokens = sum(e.token_count for e in selected)
            uncertain_refs = tuple(
                e.ref for e in selected if e.trust_label == "uncertain"
            )
            trusted_instructions = tuple(
                e.ref
                for e in selected
                if e.trust_label == "trusted"
                and e.instruction_trust == InstructionTrust.STEWARD_AUTHORED
            )
            self.telemetry.record_context_size(
                context_id=bundle.context_id,
                context_bundle_sha256=bundle.bundle_sha256,
                ranking_policy=request.ranking_policy,
                tokens=total_tokens,
            )
            return AssembledContext(
                bundle=bundle,
                entries=tuple(selected),
                ingestion_health=tuple(health),
                uncertain_record_refs=uncertain_refs,
                total_tokens=total_tokens,
                trusted_instructions=trusted_instructions,
            )

    async def explain_historical_bundle(
        self, caller: CallerContext, instance_id: str, context_id: str
    ) -> HistoricalBundleExplanation:
        """Resolve every pinned version of an old ContextBundle for audit review."""
        stored_bundle = await self.store.get_context_bundle(
            caller, instance_id, context_id
        )
        if stored_bundle is None:
            raise KnowledgeNotFoundError(f"ContextBundle {context_id} not found")
        explanations: list[HistoricalEntryExplanation] = []
        for raw in stored_bundle.entries:
            entry = ContextEntry.model_validate(raw)
            current = await self.store.get_record(
                caller, instance_id, entry.knowledge_id, entry.version
            )
            versions = await self.store.list_versions(
                caller, instance_id, entry.knowledge_id
            )
            superseded_by = next(
                (
                    v.ref
                    for v in versions
                    if current is not None
                    and v.record.version > current.record.version
                    and v.record.verification_state == VerificationState.VERIFIED.value
                ),
                None,
            )
            explanations.append(
                HistoricalEntryExplanation(
                    ref=entry.ref,
                    found=current is not None,
                    verification_state_at_assembly=entry.verification_state,
                    current_verification_state=(
                        VerificationState(current.record.verification_state)
                        if current
                        else None
                    ),
                    superseded_by=superseded_by,
                    citation=entry.citation,
                    content_text=current.content.content_text if current else "",
                    provenance=entry.provenance,
                )
            )
        health = tuple(
            ConnectorHealth.model_validate(h) for h in stored_bundle.health_snapshot
        )
        return HistoricalBundleExplanation(
            bundle=stored_bundle.bundle,
            entries=tuple(explanations),
            health_snapshot=health,
        )

    async def _collect_health(
        self, caller: CallerContext, request: ContextAssemblyRequest, as_of: str
    ) -> list[ConnectorHealth]:
        specs = list(request.connector_specs)
        known = {s.connector_id for s in specs}
        for spec in specs:
            if spec.instance_id != request.instance_id:
                raise CrossInstanceKnowledgeError(
                    "connector spec belongs to another engagement instance"
                )
        health = await collect_ingestion_health(
            self.store,
            specs,
            now_iso=as_of,
            expected_instance_id=request.instance_id,
        )
        by_id = {h.connector_id: h for h in health}
        for cid in sorted(set(request.required_connector_ids) - known):
            cp = await self.store.get_checkpoint(request.instance_id, cid)
            kind = _connector_kind(cp.connector_kind if cp is not None else None)
            by_id[cid] = evaluate_connector_health(
                request.instance_id, cid, kind, cp, now_iso=as_of
            )
        return [by_id[k] for k in sorted(by_id)]

    async def _collect_contradictions(
        self,
        caller: CallerContext,
        instance_id: str,
        base_filter: RetrievalFilter,
        candidate_refs: set[str],
        as_of_ts: float,
    ) -> tuple[list[ContextContradiction], set[str]]:
        links = await self.store.list_open_contradictions(instance_id)
        contradictions: list[ContextContradiction] = []
        involved: set[str] = set()
        for link in links:
            src_ref = f"{link.src.knowledge_id}@{link.src.version}"
            dst_ref = f"{link.dst_knowledge_id}@{link.dst_version or 'latest'}"
            refs = sorted({src_ref, dst_ref})
            src_stored = await self.store.get_record(
                caller, instance_id, link.src.knowledge_id, link.src.version
            )
            dst_stored = await self.store.get_record(
                caller, instance_id, link.dst_knowledge_id, link.dst_version
            )
            in_scope = (src_ref in candidate_refs) or (dst_ref in candidate_refs)
            if not in_scope:
                for stored in (src_stored, dst_stored):
                    if stored is not None and (
                        record_matches_filter(
                            stored,
                            base_filter,
                            as_of_ts=as_of_ts,
                            check_verification=False,
                        )
                        is None
                    ):
                        in_scope = True
                        break
            if not in_scope:
                continue
            if link.steward_endorsed:
                summary = f"Unresolved contradiction between {refs[0]} and {refs[1]}"
                involved.add(link.src.knowledge_id)
                involved.add(link.dst_knowledge_id)
            else:
                if src_ref not in candidate_refs and dst_ref not in candidate_refs:
                    continue
                summary = (
                    "Unresolved contradiction proposal (awaiting steward review) "
                    f"between {refs[0]} and {refs[1]}"
                )
            contradictions.append(
                ContextContradiction(record_refs=refs, summary=summary)
            )
        contradictions.sort(key=lambda c: tuple(c.record_refs))
        return contradictions, involved

    @staticmethod
    def _single_revision(revisions: Sequence[SourceRevision]) -> str | None:
        return revisions[0].revision if len(revisions) == 1 else None

    @staticmethod
    def _trust_for(
        record: KnowledgeRecord, as_of: str, contradicted: bool
    ) -> Literal["trusted", "uncertain"]:
        if record.verification_state != VerificationState.VERIFIED.value:
            return "uncertain"
        if record.knowledge_kind not in (
            KnowledgeKind.CURATED.value,
            KnowledgeKind.EPISODIC.value,
        ):
            return "uncertain"
        if contradicted:
            return "uncertain"
        as_of_ts = parse_utc_timestamp(as_of).timestamp()
        if parse_utc_timestamp(record.valid_from).timestamp() > as_of_ts:
            return "uncertain"
        if (
            record.valid_to
            and parse_utc_timestamp(record.valid_to).timestamp() <= as_of_ts
        ):
            return "uncertain"
        return "trusted"

    @staticmethod
    def _build_entry(
        stored: StoredKnowledgeRecord,
        *,
        trust: Literal["trusted", "uncertain"],
        score: float,
        pinned: bool,
        matched: Sequence[str],
        embedding_index_version: str | None,
    ) -> ContextEntry:
        rec = stored.record
        content = stored.content
        rendered = (
            f"[{trust.upper()}] {stored.citation}\n"
            f"{content.title}\n{content.content_text}"
        )
        source_objects: tuple[SourceObject, ...] = ()
        if (
            content.source_object_uri
            and content.source_object_digest
            and content.source_object_uri.startswith(
                ("repo://", "file://", "https://", "s3://")
            )
        ):
            source_objects = (
                SourceObject(
                    uri=content.source_object_uri,
                    digest=content.source_object_digest,
                    media_type=content.source_object_media_type,
                    classification=rec.classification,
                ),
            )
        return ContextEntry(
            knowledge_id=rec.knowledge_id,
            version=rec.version,
            ref=stored.ref,
            title=content.title,
            content_text=content.content_text,
            trust_label=trust,
            instruction_trust=content.instruction_trust,
            verification_state=VerificationState(rec.verification_state),
            knowledge_kind=KnowledgeKind(rec.knowledge_kind),
            citation=stored.citation,
            provenance=tuple(rec.provenance),
            valid_from=rec.valid_from,
            valid_to=rec.valid_to,
            source_objects=source_objects,
            token_count=estimate_tokens(rendered),
            score=round(score, 9),
            pinned=pinned,
            matched_identifiers=tuple(matched),
            embedding_index_version=embedding_index_version,
        )

    @staticmethod
    def _build_bundle(
        *,
        request: ContextAssemblyRequest,
        as_of: str,
        selected: Sequence[ContextEntry],
        contradictions: Sequence[ContextContradiction],
        omitted: Sequence[OmittedContext],
    ) -> ContextBundle:
        knowledge_refs = [
            ContextKnowledgeRef(
                knowledge_id=e.knowledge_id,
                version=e.version,
                verification_state=e.verification_state.value,
                valid_from=e.valid_from,
                valid_to=e.valid_to,
                provenance=[
                    f"{p.source}@{p.source_version} ({p.connector_version})"
                    for p in e.provenance
                ],
            )
            for e in selected
        ]
        objects: dict[str, SourceObject] = {}
        for e in selected:
            for obj in e.source_objects:
                objects.setdefault(obj.uri, obj)
        ordered_omissions = sorted({(o.scope, o.reason) for o in omitted})
        unsigned: dict[str, Any] = {
            "schema_version": CONTRACT_VERSION,
            "context_id": "00000000-0000-0000-0000-000000000000",
            "instance_id": request.instance_id,
            "task_id": request.task_id,
            "source_revisions": [
                r.model_dump(mode="json", exclude_none=True)
                for r in request.source_revisions
            ],
            "knowledge_records": [k.model_dump(mode="json") for k in knowledge_refs],
            "source_objects": [
                objects[k].model_dump(mode="json", exclude_none=True)
                for k in sorted(objects)
            ],
            "unresolved_contradictions": [
                c.model_dump(mode="json") for c in contradictions
            ],
            "omitted_context": [
                {"scope": scope, "reason": reason}
                for scope, reason in ordered_omissions
            ],
            "token_budget": request.token_budget,
            "created_at": as_of,
            "bundle_sha256": "sha256:" + "0" * 64,
        }
        context_id = deterministic_id(
            "qaas-context-bundle-v1",
            request.instance_id,
            request.task_id,
            canonical_sha256(unsigned),
        )
        unsigned["context_id"] = context_id
        bundle = ContextBundle.model_validate(unsigned)
        digest = compute_context_bundle_sha256(bundle)
        return bundle.model_copy(update={"bundle_sha256": digest})


__all__ = [
    "AssembledContext",
    "ContextAssembler",
    "ContextAssemblyRequest",
    "ContextEntry",
    "HistoricalBundleExplanation",
    "HistoricalEntryExplanation",
    "compute_context_bundle_sha256",
    "estimate_tokens",
    "parse_record_ref",
]
