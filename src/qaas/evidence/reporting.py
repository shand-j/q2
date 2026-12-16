"""Replaceable Allure per-run projection over immutable EvidenceBundles (FR-005-08)."""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from html import escape
from typing import Any
from uuid import NAMESPACE_URL, uuid5

from pydantic import BaseModel, ConfigDict, Field

from qaas.contracts.adapter_spi import (
    AdapterError,
    CancelRequest,
    Deadline,
    HealthResult,
    IdempotencyIdentity,
    OperationResult,
    ReconcileRequest,
    StartRequest,
    StatusRequest,
    check_adapter_version,
)
from qaas.contracts.common import CONTRACT_VERSION, ErrorClass, RunStatus, ShardStatus
from qaas.contracts.models import EvidenceBundle
from qaas.evidence.errors import EvidenceNotFoundError
from qaas.evidence.models import ArtifactStatus
from qaas.evidence.registry import EvidenceRegistry
from qaas.evidence.specs import ProjectionRecord, StoredArtifact, utc_now
from qaas.evidence.storage import ArtifactBlobStore, normalize_storage_key
from qaas.evidence.store import EvidenceStore
from qaas.evidence.telemetry import trace_operation

_DOCTYPE_RE = re.compile(rb"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)


class AllureProjectionManifest(BaseModel):
    """Summary of generated Allure files and immutable evidence links."""

    model_config = ConfigDict(extra="forbid")

    evidence_id: str
    result_files: list[str] = Field(default_factory=list)
    attachment_links: dict[str, str] = Field(default_factory=dict)
    index_key: str


class AllureViewGenerator:
    """Builds Allure 2 result JSON and a script-free HTML summary per EvidenceBundle."""

    def __init__(
        self, store: EvidenceStore, blobs: ArtifactBlobStore, registry: EvidenceRegistry
    ) -> None:
        """Initialize the generator over immutable evidence."""
        self.store = store
        self.blobs = blobs
        self.registry = registry

    async def generate(
        self, *, instance_id: str, evidence_id: str
    ) -> AllureProjectionManifest:
        """Generate Allure per-run files linked to original immutable artifacts."""
        bundle = await self.registry.get_bundle(
            instance_id=instance_id, evidence_id=evidence_id
        )
        artifacts = await self.store.list_artifacts(
            instance_id, run_id=bundle.run_id, attempt=bundle.attempt
        )
        verified = {
            item.artifact_id: item
            for item in artifacts
            if item.status == ArtifactStatus.VERIFIED
        }
        start_ms = int(_epoch_seconds(bundle.started_at) * 1000)
        stop_ms = int(_epoch_seconds(bundle.ended_at or bundle.started_at) * 1000)
        links = {
            artifact_id: self._artifact_url(artifact_id)
            for artifact_id in sorted(verified)
        }
        result_files: list[str] = []
        written: dict[str, bytes] = {}

        for shard in bundle.shards:
            shard_artifacts = [
                item for item in verified.values() if item.shard_id == shard.shard_id
            ]
            junit = next(
                (
                    item
                    for item in shard_artifacts
                    if item.artifact_type == "junit_xml"
                    and item.media_type in {"application/xml", "text/xml"}
                ),
                None,
            )
            cases = (
                await self._parse_junit_cases(junit, bundle, shard.shard_id, links)
                if junit is not None
                else [
                    self._shard_case(
                        bundle, shard.shard_id, shard.terminal_classification
                    )
                ]
            )
            for case_index, case in enumerate(cases):
                test_uuid = str(
                    uuid5(
                        NAMESPACE_URL,
                        f"{evidence_id}:{shard.shard_id}:{case_index}:{case['name']}",
                    )
                )
                result_name = f"allure-results/{test_uuid}-result.json"
                payload = {
                    "uuid": test_uuid,
                    "historyId": (
                        f"{bundle.run_spec_sha256}:{shard.shard_id}:{case['name']}"
                    ),
                    "testCaseId": f"{shard.shard_id}:{case['name']}",
                    "name": case["name"],
                    "fullName": f"{bundle.run_id}/{shard.shard_id}/{case['name']}",
                    "status": case["status"],
                    "statusDetails": case["statusDetails"],
                    "stage": "finished",
                    "start": start_ms,
                    "stop": stop_ms,
                    "labels": [
                        {"name": "suite", "value": shard.shard_id},
                        {"name": "epic", "value": f"run:{bundle.run_id}"},
                        {"name": "feature", "value": f"attempt:{bundle.attempt}"},
                        {
                            "name": "tag",
                            "value": f"run_spec:{bundle.run_spec_sha256[:19]}",
                        },
                    ],
                    "parameters": [
                        {"name": "run_spec_sha256", "value": bundle.run_spec_sha256},
                        {"name": "bundle_sha256", "value": bundle.bundle_sha256},
                        {"name": "evidence_id", "value": evidence_id},
                    ],
                    "links": [
                        {
                            "name": f"artifact:{artifact_id}",
                            "type": "evidence/immutable",
                            "url": url,
                        }
                        for artifact_id, url in links.items()
                        if any(
                            item.artifact_id == artifact_id for item in shard_artifacts
                        )
                    ],
                    "attachments": case["attachments"],
                }
                written[result_name] = _json_bytes(payload)
                result_files.append(result_name)

            container_uuid = str(
                uuid5(NAMESPACE_URL, f"{evidence_id}:container:{shard.shard_id}")
            )
            container_name = f"allure-results/{container_uuid}-container.json"
            written[container_name] = _json_bytes(
                {
                    "uuid": container_uuid,
                    "name": f"shard:{shard.shard_id}",
                    "start": start_ms,
                    "stop": stop_ms,
                    "children": [
                        name.removeprefix("allure-results/").removesuffix(
                            "-result.json"
                        )
                        for name in result_files
                    ],
                }
            )
            result_files.append(container_name)

        written["allure-results/environment.properties"] = _environment_properties(
            bundle
        ).encode("utf-8")
        written["allure-results/categories.json"] = _json_bytes(
            [
                {
                    "name": "Incomplete or quarantined evidence",
                    "matchedStatuses": ["broken"],
                    "messageRegex": ".*missing.*",
                }
            ]
        )
        index_html = _render_index_html(bundle, links)
        index_key = normalize_storage_key(
            f"projections/{evidence_id}/allure/index.html"
        )
        written[index_key] = index_html.encode("utf-8")

        for relative, content in written.items():
            key = (
                relative
                if relative == index_key
                else normalize_storage_key(
                    f"projections/{evidence_id}/allure/{relative}"
                )
            )
            await self.blobs.write_stream(
                key,
                _one_chunk(content),
                max_bytes=max(len(content), 1),
                media_type=_media_for(relative),
            )
        return AllureProjectionManifest(
            evidence_id=evidence_id,
            result_files=sorted(result_files),
            attachment_links=links,
            index_key=index_key,
        )

    def _artifact_url(self, artifact_id: str) -> str:
        origin = self.registry.safety_policy.artifact_origin.rstrip("/")
        return f"{origin}/v1/artifacts/{artifact_id}/content"

    async def _parse_junit_cases(
        self,
        artifact: StoredArtifact,
        bundle: EvidenceBundle,
        shard_id: str,
        links: dict[str, str],
    ) -> list[dict[str, Any]]:
        raw = await self.blobs.read_bytes(
            artifact.storage_key, max_bytes=32 * 1024 * 1024
        )
        if _DOCTYPE_RE.search(raw):
            return [
                self._shard_case(
                    bundle, shard_id, ShardStatus.FAILED, "DTD forbidden in JUnit XML"
                )
            ]
        try:
            root = ET.fromstring(raw)
        except ET.ParseError:
            return [
                self._shard_case(
                    bundle, shard_id, ShardStatus.FAILED, "malformed JUnit XML"
                )
            ]
        elements = [root] if root.tag == "testcase" else list(root.iter("testcase"))
        if not elements:
            return [
                self._shard_case(
                    bundle,
                    shard_id,
                    ShardStatus.INCOMPLETE,
                    "JUnit XML contained no testcases",
                )
            ]
        cases: list[dict[str, Any]] = []
        for element in elements[:5000]:
            name = element.get("name", "unnamed-test")
            classname = element.get("classname", shard_id)
            failure = element.find("failure")
            error = element.find("error")
            skipped = element.find("skipped")
            details: dict[str, str] = {}
            if failure is not None:
                status = "failed"
                details = {
                    "message": escape(failure.get("message", "test failure"))[:2048],
                    "trace": escape((failure.text or "")[:8192]),
                }
            elif error is not None:
                status = "broken"
                details = {
                    "message": escape(error.get("message", "test error"))[:2048],
                    "trace": escape((error.text or "")[:8192]),
                }
            elif skipped is not None:
                status = "skipped"
                details = {"message": escape(skipped.get("message", "skipped"))[:2048]}
            elif not (
                bundle.completeness.complete and bundle.status == RunStatus.PASSED
            ):
                status = "broken"
                details = {
                    "message": "test passed but run evidence is incomplete: "
                    + "; ".join(bundle.completeness.reasons)
                }
            else:
                status = "passed"
            cases.append(
                {
                    "name": f"{classname}.{name}"[:512],
                    "status": status,
                    "statusDetails": details,
                    "attachments": [],
                }
            )
        return cases

    @staticmethod
    def _shard_case(
        bundle: EvidenceBundle,
        shard_id: str,
        classification: ShardStatus,
        detail: str | None = None,
    ) -> dict[str, Any]:
        if classification == ShardStatus.PASSED:
            status = (
                "passed"
                if bundle.completeness.complete and bundle.status == RunStatus.PASSED
                else "broken"
            )
        elif classification in (ShardStatus.INCOMPLETE, ShardStatus.QUARANTINED):
            status = "broken"
        elif classification == ShardStatus.CANCELLED:
            status = "skipped"
        else:
            status = "failed"
        message = (
            detail or "; ".join(bundle.completeness.reasons) or classification.value
        )
        return {
            "name": f"shard:{shard_id}",
            "status": status,
            "statusDetails": {"message": escape(message)[:2048]},
            "attachments": [],
        }


class ReportingAdapter:
    """Reporting SPI v1 adapter producing replaceable Allure per-run projections."""

    def __init__(
        self, store: EvidenceStore, blobs: ArtifactBlobStore, registry: EvidenceRegistry
    ) -> None:
        """Initialize the reporting adapter."""
        self.store = store
        self.blobs = blobs
        self.registry = registry
        self.generator = AllureViewGenerator(store, blobs, registry)

    async def start(self, request: StartRequest) -> OperationResult:
        """Start or return an idempotent projection for an EvidenceBundle."""
        check_adapter_version(request.contract_version)
        evidence_id = str(request.payload.get("evidence_id", ""))
        kind = str(request.payload.get("projection_kind", ""))
        if kind not in {"allure", "reportportal"}:
            msg = f"unsupported projection_kind: {kind!r}"
            raise ValueError(msg)
        bundle = await self.registry.get_bundle(
            instance_id=request.identity.instance_id, evidence_id=evidence_id
        )
        identity = IdempotencyIdentity(
            instance_id=bundle.instance_id,
            run_id=bundle.run_id,
            attempt=bundle.attempt,
            idempotency_key=request.identity.idempotency_key,
            request_sha256=request.identity.request_sha256,
        )
        existing = await self.store.get_projection(
            bundle.instance_id, evidence_id, kind
        )
        if existing is not None and existing.state == "succeeded":
            return self._result(request.contract_version, identity, existing)
        if kind == "reportportal":
            now = utc_now()
            failed = ProjectionRecord(
                evidence_id=evidence_id,
                instance_id=bundle.instance_id,
                projection_kind=kind,
                state="failed",
                error={
                    "error_class": ErrorClass.PRODUCT_FAILURE.value,
                    "code": "reportportal_not_configured",
                    "message": "optional ReportPortal projection is disabled in M1",
                    "retryable": False,
                    "outcome_unknown": False,
                },
                created_at=existing.created_at if existing else now,
                updated_at=now,
            )
            saved = await self.store.save_projection(failed)
            return self._result(request.contract_version, identity, saved)

        with trace_operation(
            "evidence.reporting.allure",
            attributes={
                "qaas.instance_id": bundle.instance_id,
                "qaas.run_id": bundle.run_id,
                "qaas.evidence_id": evidence_id,
            },
        ):
            manifest = await self.generator.generate(
                instance_id=bundle.instance_id, evidence_id=evidence_id
            )
            now = utc_now()
            record = ProjectionRecord(
                evidence_id=evidence_id,
                instance_id=bundle.instance_id,
                projection_kind=kind,
                state="succeeded",
                uri=self.blobs.uri_for(manifest.index_key),
                created_at=existing.created_at if existing else now,
                updated_at=now,
            )
            saved = await self.store.save_projection(record)
            return self._result(request.contract_version, identity, saved)

    @staticmethod
    def _result(
        version: str, identity: IdempotencyIdentity, record: ProjectionRecord
    ) -> OperationResult:
        return OperationResult(
            contract_version=version,
            identity=identity,
            state=record.state,
            provider_handle=record.projection_id,
            accepted_at=record.created_at.isoformat().replace("+00:00", "Z"),
            updated_at=record.updated_at.isoformat().replace("+00:00", "Z"),
            error=(AdapterError.model_validate(record.error) if record.error else None),
        )

    async def status(self, request: StatusRequest) -> OperationResult:
        """Query projection status by evidence identity."""
        check_adapter_version(request.contract_version)
        bundle = await self.registry.get_bundle(
            instance_id=request.identity.instance_id,
            evidence_id=request.identity.idempotency_key.split(":")[0]
            if ":" in request.identity.idempotency_key
            else request.identity.idempotency_key,
        )
        record = await self.store.get_projection(
            bundle.instance_id, bundle.evidence_id, "allure"
        )
        if record is None:
            return OperationResult(
                contract_version=request.contract_version,
                identity=request.identity,
                state="unknown",
                provider_handle=None,
                accepted_at=utc_now().isoformat().replace("+00:00", "Z"),
                updated_at=utc_now().isoformat().replace("+00:00", "Z"),
                error=AdapterError(
                    error_class=ErrorClass.INFRASTRUCTURE_FAILURE,
                    code="projection_not_found",
                    message="no projection recorded for identity",
                    retryable=False,
                    outcome_unknown=True,
                ),
            )
        return self._result(request.contract_version, request.identity, record)

    async def cancel(self, request: CancelRequest) -> OperationResult:
        """Cancel a projection without mutating original evidence."""
        check_adapter_version(request.contract_version)
        record = await self.store.get_projection(
            request.identity.instance_id,
            request.identity.idempotency_key.split(":")[0],
            "allure",
        )
        if record is None:
            raise EvidenceNotFoundError("projection not found")
        if record.state == "cancelled":
            return self._result(request.contract_version, request.identity, record)
        cancelled = record.model_copy(
            update={"state": "cancelled", "updated_at": utc_now()}
        )
        saved = await self.store.save_projection(cancelled)
        return self._result(request.contract_version, request.identity, saved)

    async def reconcile(self, request: ReconcileRequest) -> OperationResult:
        """Reconcile an interrupted projection by original identity."""
        check_adapter_version(request.contract_version)
        evidence_id = request.identity.idempotency_key.split(":")[0]
        existing = await self.store.get_projection(
            request.identity.instance_id, evidence_id, "allure"
        )
        if existing is not None and existing.state == "succeeded":
            return self._result(request.contract_version, request.identity, existing)
        return await self.start(
            StartRequest(
                contract_version=request.contract_version,
                identity=request.identity,
                deadline=Deadline(timeout_seconds=60),
                payload={"evidence_id": evidence_id, "projection_kind": "allure"},
            )
        )

    async def health(self, contract_version: str = CONTRACT_VERSION) -> HealthResult:
        """Report projection adapter health."""
        check_adapter_version(contract_version)
        healthy = await self.blobs.health()
        return HealthResult(
            contract_version=contract_version,
            healthy=healthy,
            checked_at=utc_now().isoformat().replace("+00:00", "Z"),
            capabilities=["start", "status", "cancel", "reconcile", "health", "allure"],
        )


def _epoch_seconds(timestamp: str) -> float:
    from qaas.contracts.common import parse_utc_timestamp

    return parse_utc_timestamp(timestamp).timestamp()


def _json_bytes(value: Any) -> bytes:
    return (
        json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    ).encode("utf-8")


def _environment_properties(bundle: EvidenceBundle) -> str:
    env = bundle.environment
    lines = {
        "qaas.evidence_id": bundle.evidence_id,
        "qaas.run_id": bundle.run_id,
        "qaas.attempt": str(bundle.attempt),
        "qaas.run_spec_sha256": bundle.run_spec_sha256,
        "qaas.bundle_sha256": bundle.bundle_sha256,
        "qaas.status": bundle.status.value,
        "qaas.complete": str(bundle.completeness.complete).lower(),
        "qaas.runtime": f"{env.runtime.language}@{env.runtime.version}",
        "qaas.images": ",".join(env.images),
        "qaas.network_policy": env.network_policy,
        "qaas.region": env.region or "",
    }
    return "".join(f"{key}={value}\n" for key, value in sorted(lines.items()))


def _render_index_html(bundle: EvidenceBundle, links: dict[str, str]) -> str:
    rows = "".join(
        f"<tr><td>{escape(shard.shard_id)}</td>"
        f"<td>{escape(shard.terminal_classification.value)}</td>"
        f"<td>{'yes' if shard.required_artifacts_present else 'no'}</td></tr>"
        for shard in bundle.shards
    )
    artifact_items = "".join(
        f'<li><a href="{escape(url, quote=True)}">{escape(artifact_id)}</a></li>'
        for artifact_id, url in sorted(links.items())
    )
    missing = "".join(
        f"<li>{escape(reason)}</li>" for reason in bundle.completeness.reasons
    )
    return (
        '<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">'
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
        "style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\">"
        f"<title>Evidence {escape(bundle.evidence_id)}</title></head><body>"
        f"<h1>Run {escape(bundle.run_id)} (attempt {bundle.attempt})</h1>"
        f"<p>Status: <strong>{escape(bundle.status.value)}</strong> | "
        f"Complete: {str(bundle.completeness.complete).lower()}</p>"
        f"<p>RunSpec SHA-256: <code>{escape(bundle.run_spec_sha256)}</code></p>"
        f"<p>Bundle SHA-256: <code>{escape(bundle.bundle_sha256)}</code></p>"
        f"<h2>Shards</h2><table><thead><tr><th>Shard</th><th>Classification</th>"
        f"<th>Artifacts present</th></tr></thead><tbody>{rows}</tbody></table>"
        f"<h2>Missing required evidence</h2><ul>{missing}</ul>"
        f"<h2>Immutable artifacts</h2><ul>{artifact_items}</ul>"
        "</body></html>\n"
    )


def _media_for(path: str) -> str:
    if path.endswith(".json"):
        return "application/json"
    if path.endswith(".html"):
        return "text/html"
    return "text/plain"


async def _one_chunk(data: bytes) -> Any:
    yield data


__all__ = [
    "AllureProjectionManifest",
    "AllureViewGenerator",
    "ReportingAdapter",
]
