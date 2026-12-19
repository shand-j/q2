"""PRD-004-faithful in-memory HTTP broker double for Round-2 regression tests.

Models PRD-004 ``policy.ts`` (``compileExecutionRequest``, ``computeSuiteDigest``,
``planShardInputs``) and ``server.ts``/``service.ts`` (SPI schemas, AJV optional
``request_sha256`` string rule, execution-scoped lifecycle, identity checks on
``status``/``cancel``/``reconcile``, and ``toOperationResult`` summaries) against
both PR #29 heads ``d830e3d9`` and ``9541ec2a``.
"""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Callable
from functools import lru_cache
from pathlib import Path
from typing import Any

import httpx
from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

from qaas.contracts.canonical import (
    canonical_sha256,
    compute_shard_idempotency_key,
    compute_shard_key,
    run_spec_sha256,
)
from qaas.contracts.common import CONTRACT_VERSION
from qaas.contracts.models import RunSpec

REPO_ROOT = Path(__file__).resolve().parents[3]
GOLDEN_SPEC_PATH = REPO_ROOT / "tests/fixtures/contracts/valid/run-spec.json"
TOKEN = "r2-synthetic-broker-token-0123456789abcdef"
TERMINAL_SHARD_STATES = {
    "passed",
    "failed",
    "infrastructure_failed",
    "cancelled",
    "quarantined",
    "incomplete",
}


def load_golden_spec() -> dict[str, Any]:
    return json.loads(GOLDEN_SPEC_PATH.read_text(encoding="utf-8"))


@lru_cache(maxsize=1)
def _registry() -> Registry[Any]:
    resources: list[tuple[str, Resource[dict[str, Any]]]] = []
    for path in sorted((REPO_ROOT / "contracts").rglob("*.json")):
        doc = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(doc, dict) and "$id" in doc and "$schema" in doc:
            resources.append(
                (
                    str(doc["$id"]),
                    Resource.from_contents(doc, default_specification=DRAFT202012),
                )
            )
    return Registry().with_resources(resources)


def spi_validator(schema_path: str) -> Draft202012Validator:
    base, _, fragment = schema_path.partition("#")
    schema_id = f"https://factory.internal/schemas/qaas/{base}"
    wrapper = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": f"{schema_id}-r2-test-wrapper",
        "$ref": f"{schema_id}#{fragment}",
    }
    registry = _registry().with_resource(
        wrapper["$id"],
        Resource.from_contents(wrapper, default_specification=DRAFT202012),
    )
    return Draft202012Validator(wrapper, registry=registry)


def reference_suite_digest(spec: RunSpec, profile_digest: str) -> str:
    wire = spec.canonical_wire_dict()
    if wire["source"].get("suite_digest"):
        return str(wire["source"]["suite_digest"])
    return canonical_sha256(
        {
            "repository": wire["source"]["repository"],
            "revision": wire["source"]["revision"],
            "profile_digest": profile_digest,
            "execution_profile": wire["execution_profile"],
            "acceptance_profile": wire["acceptance_profile"],
        }
    )


class R2StrictBroker:
    """Schema- and identity-enforcing PRD-004 broker double."""

    def __init__(
        self,
        instance_id: str,
        *,
        token: str = TOKEN,
        spec: dict[str, Any] | None = None,
        strict_9541_handle_binding: bool = True,
    ) -> None:
        self.instance_id = instance_id
        self.token = token
        self.spec = spec or load_golden_spec()
        self.strict_9541_handle_binding = strict_9541_handle_binding
        self.requests: list[httpx.Request] = []
        self.executions: dict[str, dict[str, Any]] = {}
        self.by_scope: dict[tuple[str, str, str, int], str] = {}
        self.executions_started_total = 0
        self.start_requests: list[dict[str, Any]] = []
        self.status_calls: list[dict[str, Any]] = []
        self.cancel_calls: list[dict[str, Any]] = []
        self.reconcile_calls: list[dict[str, Any]] = []
        self.faults: dict[str, list[Any]] = {}
        self.hooks: list[
            Callable[[httpx.Request, httpx.Response], httpx.Response | None]
        ] = []
        self.profile_digests: dict[str, str] = {}
        self.cancel_mode = "terminal"
        self.auto_outcome: str | None = None
        self.destroy_available = True
        self.reconcile_retries_teardown = True
        self.teardown_retry_calls: list[str] = []
        self.v1_reconcile_calls: list[dict[str, Any]] = []
        self.now = "2026-12-18T00:00:00Z"

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle)

    def push_fault(self, path: str, fault: Any) -> None:
        self.faults.setdefault(path, []).append(fault)

    @staticmethod
    def error_response(
        status: int,
        code: str,
        classification: str,
        message: str,
        *,
        outcome_unknown: bool = False,
        retryable: bool = False,
    ) -> httpx.Response:
        return httpx.Response(
            status,
            json={
                "error": {
                    "code": code,
                    "message": message,
                    "retryable": retryable,
                    "classification": classification,
                    "error_class": classification,
                    "outcome_unknown": outcome_unknown,
                }
            },
        )

    def _validate(self, schema: str, body: dict[str, Any]) -> httpx.Response | None:
        errors = list(spi_validator(schema).iter_errors(body))
        if errors:
            return self.error_response(
                422, "VALIDATION_FAILED", "product_failure", errors[0].message
            )
        return None

    def operation_result(
        self, record: dict[str, Any], *, force_state: str | None = None
    ) -> dict[str, Any]:
        outcome = record["outcome"]
        if force_state is not None:
            state = force_state
        elif outcome == "unknown" or record["state"] == "reconciling":
            state = "unknown"
        elif record["state"] == "queued":
            state = "accepted"
        elif record["state"] == "running":
            state = "running"
        elif outcome == "passed":
            state = "succeeded"
        elif outcome == "cancelled":
            state = "cancelled"
        else:
            state = "failed"
        error: dict[str, Any] | None = None
        if state == "unknown":
            error = {
                "error_class": "unknown",
                "code": "UNKNOWN_OUTCOME",
                "message": "Execution outcome is unknown pending reconciliation",
                "retryable": False,
                "outcome_unknown": True,
            }
        elif state == "failed":
            failed = next(
                (
                    s["attempts"][-1]
                    for s in record["shards"]
                    if s["attempts"][-1].get("outcome")
                    not in ("passed", "cancelled", None)
                ),
                None,
            )
            error = {
                "error_class": (failed or {}).get("classification")
                or "infrastructure_failure",
                "code": (failed or {}).get("error_code") or "OUTCOME_FAILED",
                "message": (failed or {}).get("message") or "execution failed",
                "retryable": bool((failed or {}).get("retryable", False)),
                "outcome_unknown": False,
            }
        return {
            "contract_version": CONTRACT_VERSION,
            "identity": {
                "instance_id": record["instance_id"],
                "run_id": record["run_id"],
                "attempt": record["attempt"],
                "idempotency_key": record["idempotency_key"],
                "request_sha256": record["run_spec_sha256"],
            },
            "state": state,
            "provider_handle": record["execution_id"],
            "accepted_at": record["created_at"],
            "updated_at": record["updated_at"],
            "error": error,
        }

    def set_shard_outcome(
        self,
        execution_id: str,
        ordinal: int,
        outcome: str,
        *,
        classification: str | None = None,
        error_code: str | None = None,
        message: str | None = None,
        missing_evidence: list[str] | None = None,
        egress_denials: int = 0,
        retryable: bool = False,
        sandbox_id: str | None = None,
    ) -> None:
        record = self.executions[execution_id]
        shard = next(s for s in record["shards"] if s["ordinal"] == ordinal)
        attempt = shard["attempts"][-1]
        attempt.update(
            {
                "state": outcome,
                "outcome": outcome,
                "classification": classification,
                "error_code": error_code,
                "message": message,
                "ended_at": self.now,
                "missing_evidence": list(missing_evidence or []),
                "egress_denials": egress_denials,
                "retryable": retryable,
                "sandbox_id": sandbox_id
                or attempt.get("sandbox_id")
                or f"sbx-{ordinal:03d}",
                "artifacts": [
                    {
                        "name": "junit.xml",
                        "evidence_kind": "junit_xml",
                        "path": "/qaas/out/junit.xml",
                        "media_type": "application/xml",
                        "size_bytes": 128,
                        "sha256": "sha256:" + "a" * 64,
                        "truncated": False,
                    }
                ]
                if outcome == "passed"
                else attempt.get("artifacts", []),
                "provenance": {"destroyed": True},
            }
        )
        shard["state"] = outcome
        shard["outcome"] = outcome
        self.refresh_summary(record)

    def refresh_summary(self, record: dict[str, Any]) -> None:
        shards = record["shards"]
        active = [
            s
            for s in shards
            if s["state"] not in TERMINAL_SHARD_STATES and s["state"] != "unknown"
        ]
        if active:
            record["state"] = (
                "reconciling"
                if any(s["state"] == "reconciling" for s in shards)
                else "running"
            )
            record["outcome"] = None
            return
        if any(s["state"] == "unknown" or s["outcome"] == "unknown" for s in shards):
            record["state"] = "reconciling"
            record["outcome"] = "unknown"
            record["complete"] = False
            return
        record["state"] = "terminal"
        missing: list[str] = []
        for shard in shards:
            att = shard["attempts"][-1]
            for item in att.get("missing_evidence") or []:
                missing.append(f"{shard['ordinal']}/{shard['total']}:{item}")
            if att.get("outcome") in (None, "unknown"):
                missing.append(f"{shard['ordinal']}/{shard['total']}:terminal_result")
        record["missing_required"] = list(dict.fromkeys(missing))
        record["complete"] = len(missing) == 0
        outcomes = [s["outcome"] for s in shards]
        if "quarantined" in outcomes:
            record["outcome"] = "quarantined"
        elif "infrastructure_failed" in outcomes:
            record["outcome"] = "infrastructure_failed"
        elif "cancelled" in outcomes:
            record["outcome"] = "cancelled"
        elif not record["complete"] or any(
            o in ("incomplete", None, "unknown") for o in outcomes
        ):
            record["outcome"] = "incomplete"
        elif "failed" in outcomes:
            record["outcome"] = "failed"
        else:
            record["outcome"] = "passed"

    def set_running(self, execution_id: str, ordinal: int) -> None:
        record = self.executions[execution_id]
        shard = next(s for s in record["shards"] if s["ordinal"] == ordinal)
        shard["state"] = "running"
        shard["attempts"][-1]["state"] = "running"
        shard["attempts"][-1]["sandbox_id"] = (
            shard["attempts"][-1].get("sandbox_id") or f"sbx-{ordinal:03d}"
        )
        self.refresh_summary(record)

    def complete_cancellation(self, execution_id: str) -> None:
        record = self.executions[execution_id]
        for shard in record["shards"]:
            if shard["state"] not in TERMINAL_SHARD_STATES:
                shard["state"] = "cancelled"
                shard["outcome"] = "cancelled"
                att = shard["attempts"][-1]
                att["state"] = "cancelled"
                att["outcome"] = "cancelled"
                att["provenance"] = {"destroyed": True}
        record["cancellation_requested"] = True
        self.refresh_summary(record)

    def _lookup(
        self, identity: dict[str, Any], handle: str | None
    ) -> tuple[dict[str, Any] | None, httpx.Response | None]:
        if identity["instance_id"] != self.instance_id:
            return None, self.error_response(
                403, "CROSS_ENGAGEMENT", "security_signal", "cross engagement"
            )
        if handle:
            record = self.executions.get(handle)
            if record is None:
                return None, None
            if record["instance_id"] != self.instance_id:
                return None, self.error_response(
                    403,
                    "CROSS_ENGAGEMENT",
                    "security_signal",
                    "cross engagement",
                )
            if self.strict_9541_handle_binding and (
                record["run_id"] != identity["run_id"]
                or record["idempotency_key"] != identity["idempotency_key"]
                or record["attempt"] != identity["attempt"]
            ):
                return None, self.error_response(
                    409,
                    "IDEMPOTENCY_CONFLICT",
                    "product_failure",
                    "provider_handle does not match the supplied identity",
                )
            return record, None
        scope = (
            identity["instance_id"],
            identity["run_id"],
            identity["idempotency_key"],
            identity["attempt"],
        )
        exec_id = self.by_scope.get(scope)
        return (self.executions.get(exec_id) if exec_id else None), None

    def _start_execution(self, body: dict[str, Any]) -> httpx.Response:
        invalid = self._validate(
            "adapter-spi/v1/execution-adapter.json#/properties/start", body
        )
        if invalid is not None:
            return invalid
        self.start_requests.append(body)
        spec = RunSpec.model_validate(body["payload"]["run_spec"])
        digest = run_spec_sha256(spec)
        identity = body["identity"]
        if (
            spec.instance_id != self.instance_id
            or identity["instance_id"] != self.instance_id
            or identity["run_id"] != spec.run_id
            or spec.source.instance_id not in (None, self.instance_id)
        ):
            return self.error_response(
                403, "CROSS_ENGAGEMENT", "security_signal", "foreign identity"
            )
        if identity["idempotency_key"] != spec.idempotency_key:
            return self.error_response(
                409,
                "IDEMPOTENCY_CONFLICT",
                "security_signal",
                "identity.idempotency_key must match run_spec.idempotency_key",
            )
        if identity.get("request_sha256") != digest:
            return self.error_response(
                409, "IDEMPOTENCY_CONFLICT", "product_failure", "digest mismatch"
            )
        if spec.policy is None or spec.policy.decision != "allow":
            return self.error_response(
                403, "POLICY_REJECTED", "security_signal", "policy allow required"
            )
        known_profile_digest = self.profile_digests.get(
            spec.execution_profile.profile_id
        )
        if (
            spec.execution_profile.sha256 is not None
            and known_profile_digest is not None
            and spec.execution_profile.sha256 != known_profile_digest
        ):
            return self.error_response(
                403,
                "PROFILE_SIGNATURE_INVALID",
                "security_signal",
                "runner profile digest mismatch",
            )
        profile_digest = spec.execution_profile.sha256 or known_profile_digest or ""
        suite_digest = reference_suite_digest(spec, profile_digest)
        keys = body["payload"]["shard_keys"]
        total = len(keys)
        for idx, key in enumerate(keys):
            match = re.fullmatch(r"([1-9][0-9]*)(?:/([1-9][0-9]*))?", key)
            if match and not re.fullmatch(r"sha256:[0-9a-f]{64}", key):
                if match.group(2) and int(match.group(2)) != total:
                    return self.error_response(
                        422,
                        "VALIDATION_FAILED",
                        "product_failure",
                        "shard key total mismatch",
                    )
                continue
            expected = compute_shard_key(
                spec.run_id, profile_digest, suite_digest, idx + 1, total
            )
            if key != expected:
                return self.error_response(
                    422,
                    "VALIDATION_FAILED",
                    "product_failure",
                    f"shard_keys[{idx}] does not match deterministic shard key",
                )
        scope = (
            spec.instance_id,
            spec.run_id,
            spec.idempotency_key,
            body["identity"]["attempt"],
        )
        existing_id = self.by_scope.get(scope)
        if existing_id is not None:
            existing = self.executions[existing_id]
            if existing["run_spec_sha256"] != digest:
                return self.error_response(
                    409,
                    "IDEMPOTENCY_CONFLICT",
                    "security_signal",
                    "different RunSpec for idempotency key",
                )
            return httpx.Response(200, json=self.operation_result(existing))

        execution_id = f"exec_{uuid.uuid4()}"
        attempt_no = body["identity"]["attempt"]
        record: dict[str, Any] = {
            "execution_id": execution_id,
            "instance_id": spec.instance_id,
            "run_id": spec.run_id,
            "intent_id": spec.intent_id,
            "idempotency_key": spec.idempotency_key,
            "run_spec_sha256": digest,
            "attempt": attempt_no,
            "state": "running",
            "outcome": None,
            "complete": False,
            "missing_required": [],
            "cancellation_requested": False,
            "created_at": self.now,
            "updated_at": self.now,
            "shards": [
                {
                    "shard_key": key,
                    "ordinal": idx + 1,
                    "total": total,
                    "state": "queued",
                    "outcome": None,
                    "attempts": [
                        {
                            "attempt": attempt_no,
                            "shard_key": key,
                            "idempotency_key": compute_shard_idempotency_key(
                                spec.instance_id,
                                spec.run_id,
                                attempt_no,
                                key,
                            ),
                            "state": "queued",
                            "outcome": None,
                            "classification": None,
                            "error_code": None,
                            "message": None,
                            "retryable": False,
                            "sandbox_id": f"sbx-{execution_id[-6:]}-{idx + 1}",
                            "artifacts": [],
                            "missing_evidence": [],
                            "egress_denials": 0,
                            "provenance": None,
                        }
                    ],
                }
                for idx, key in enumerate(keys)
            ],
        }
        self.executions[execution_id] = record
        self.by_scope[scope] = execution_id
        self.executions_started_total += 1
        if self.auto_outcome is not None:
            for ordinal in range(1, total + 1):
                self.set_shard_outcome(
                    execution_id,
                    ordinal,
                    self.auto_outcome,
                    classification=(
                        "passed" if self.auto_outcome == "passed" else "product_failure"
                    ),
                )
        return httpx.Response(200, json=self.operation_result(record))

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path.rstrip("/") or "/"
        auth = request.headers.get("authorization", "")
        if auth != f"Bearer {self.token}":
            return self.error_response(
                401,
                "UNAUTHENTICATED",
                "security_signal",
                "Missing or invalid bearer token",
            )

        queued_faults = self.faults.get(path)
        if queued_faults:
            fault = queued_faults.pop(0)
            if isinstance(fault, httpx.Response):
                return self._run_hooks(request, fault)
            if isinstance(fault, Exception):
                raise fault
            if callable(fault):
                result = fault(request)
                if isinstance(result, httpx.Response):
                    return self._run_hooks(request, result)

        if path == "/health" and request.method == "GET":
            return httpx.Response(
                200,
                json={
                    "contract_version": CONTRACT_VERSION,
                    "healthy": True,
                    "checked_at": self.now,
                    "capabilities": ["start", "status", "cancel", "reconcile"],
                    "error": None,
                },
            )
        if path == "/v1/profiles" and request.method == "GET":
            profiles = [
                {"profile_id": pid, "version": "1.0.0", "digest": digest}
                for pid, digest in self.profile_digests.items()
            ]
            return httpx.Response(200, json={"profiles": profiles})

        body = json.loads(request.content) if request.content else {}
        response: httpx.Response | None = None

        if path == "/execution/start" and request.method == "POST":
            response = self._start_execution(body)

        elif path == "/execution/status" and request.method == "POST":
            invalid = self._validate(
                "adapter-spi/v1/common.json#/$defs/statusRequest", body
            )
            if invalid is not None:
                response = invalid
            else:
                self.status_calls.append(body)
                record, error = self._lookup(
                    body["identity"], body.get("provider_handle")
                )
                if error is not None:
                    response = error
                elif record is None:
                    response = self.error_response(
                        404, "EXECUTION_NOT_FOUND", "missing_context", "not found"
                    )
                else:
                    response = httpx.Response(200, json=self.operation_result(record))

        elif path == "/execution/cancel" and request.method == "POST":
            invalid = self._validate(
                "adapter-spi/v1/common.json#/$defs/cancelRequest", body
            )
            if invalid is not None:
                response = invalid
            else:
                self.cancel_calls.append(body)
                record, error = self._lookup(body["identity"], None)
                if error is not None:
                    response = error
                elif record is None:
                    response = self.error_response(
                        404, "EXECUTION_NOT_FOUND", "missing_context", "not found"
                    )
                else:
                    record["cancellation_requested"] = True
                    if self.cancel_mode == "terminal" and (
                        record["state"] != "terminal"
                    ):
                        self.complete_cancellation(record["execution_id"])
                    response = httpx.Response(200, json=self.operation_result(record))

        elif path == "/execution/reconcile" and request.method == "POST":
            invalid = self._validate(
                "adapter-spi/v1/common.json#/$defs/reconcileRequest", body
            )
            if invalid is not None:
                response = invalid
            else:
                self.reconcile_calls.append(body)
                record, error = self._lookup(
                    body["identity"], body.get("provider_handle")
                )
                if error is not None:
                    response = error
                elif record is None:
                    response = self.error_response(
                        404, "EXECUTION_NOT_FOUND", "missing_context", "not found"
                    )
                elif (
                    self.reconcile_retries_teardown
                    and self.destroy_available
                    and record["state"] == "terminal"
                ):
                    self._retry_terminal_teardown(record)
                    response = httpx.Response(200, json=self.operation_result(record))
                else:
                    response = httpx.Response(200, json=self.operation_result(record))

        elif path == "/v1/reconcile" and request.method == "POST":
            if body.get("instance_id") != self.instance_id:
                response = self.error_response(
                    403, "CROSS_ENGAGEMENT", "security_signal", "instance mismatch"
                )
            else:
                self.v1_reconcile_calls.append(body)
                target = self.executions.get(str(body.get("execution_id")))
                destroyed: list[str] = []
                if (
                    target is not None
                    and body.get("include_orphans", True)
                    and self.destroy_available
                ):
                    destroyed = self._retry_terminal_teardown(target)
                response = httpx.Response(
                    200,
                    json={
                        "reconciled": [],
                        "adopted_sandboxes": [],
                        "destroyed_orphans": destroyed,
                        "still_unknown": [],
                    },
                )

        else:
            exec_match = re.fullmatch(
                r"/v1/executions/([^/]+)(?:/(shards|logs))?", path
            )
            if exec_match and request.method == "GET":
                record = self.executions.get(exec_match.group(1))
                if record is None:
                    response = self.error_response(
                        404, "EXECUTION_NOT_FOUND", "missing_context", "not found"
                    )
                elif record["instance_id"] != self.instance_id:
                    response = self.error_response(
                        403, "CROSS_ENGAGEMENT", "security_signal", "foreign"
                    )
                else:
                    sub = exec_match.group(2)
                    if sub == "shards":
                        response = httpx.Response(
                            200,
                            json={
                                "execution_id": record["execution_id"],
                                "shards": record["shards"],
                            },
                        )
                    elif sub == "logs":
                        response = httpx.Response(
                            200,
                            json={
                                "execution_id": record["execution_id"],
                                "logs": [
                                    {
                                        "sequence": 1,
                                        "execution_id": record["execution_id"],
                                        "shard_key": record["shards"][0]["shard_key"],
                                        "attempt": record["attempt"],
                                        "stream": "stdout",
                                        "text": "running deterministic suite\n",
                                        "truncated": False,
                                        "timestamp": self.now,
                                    }
                                ],
                            },
                        )
                    else:
                        response = httpx.Response(200, json={"execution": record})

        if response is None:
            response = self.error_response(
                404, "EXECUTION_NOT_FOUND", "missing_context", "route not found"
            )
        return self._run_hooks(request, response)

    def _retry_terminal_teardown(self, record: dict[str, Any]) -> list[str]:
        destroyed: list[str] = []
        for shard in record["shards"]:
            att = shard["attempts"][-1]
            if shard["state"] not in TERMINAL_SHARD_STATES:
                continue
            provenance = att.get("provenance")
            if (
                isinstance(provenance, dict)
                and provenance.get("destroyed") is False
                and att.get("sandbox_id")
            ):
                provenance["destroyed"] = True
                destroyed.append(str(att["sandbox_id"]))
                self.teardown_retry_calls.append(record["execution_id"])
        return destroyed

    def _run_hooks(
        self, request: httpx.Request, response: httpx.Response
    ) -> httpx.Response:
        for hook in self.hooks:
            replaced = hook(request, response)
            if replaced is not None:
                response = replaced
        return response
