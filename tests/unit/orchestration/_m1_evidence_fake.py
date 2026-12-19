"""Synthetic PRD-004 broker double with staged artifact downloads (offline)."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote
from uuid import uuid4

import httpx

from qaas.contracts.canonical import (
    compute_shard_idempotency_key,
    compute_shard_key,
    run_spec_sha256,
)
from qaas.contracts.common import CONTRACT_VERSION
from qaas.contracts.models import RunSpec
from qaas.orchestration.broker_provider import constant_time_token_equals
from qaas.orchestration.sharding import compute_suite_digest, shard_profile_digest

SYNTHETIC_BROKER_TOKEN = "m1-synthetic-broker-token-0123456789abcdef"
TERMINAL_STATES = {
    "passed",
    "failed",
    "infrastructure_failed",
    "cancelled",
    "quarantined",
    "incomplete",
}


def _now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


class SyntheticStagedBroker:
    """In-memory broker implementing SPI + non-SPI staged artifact routes."""

    def __init__(
        self,
        instance_id: str,
        *,
        profile_digest: str,
        profile_image: str,
        profile_id: str = "unit-python",
        profile_version: str = "1.0.0",
        required_evidence: list[str] | None = None,
        token: str = SYNTHETIC_BROKER_TOKEN,
    ) -> None:
        self.instance_id = instance_id
        self.profile_digest = profile_digest
        self.profile_image = profile_image
        self.profile_id = profile_id
        self.profile_version = profile_version
        self.required_evidence = (
            list(required_evidence)
            if required_evidence is not None
            else ["junit_xml", "result_json"]
        )
        self.token = token
        self.executions: dict[str, dict[str, Any]] = {}
        self.by_scope: dict[tuple[str, str, str, int], str] = {}
        self.staged_blobs: dict[tuple[str, str], bytes] = {}
        self.requests: list[httpx.Request] = []
        self.start_bodies: list[tuple[str, dict[str, Any]]] = []
        self.cancel_calls: list[dict[str, Any]] = []
        self.download_requests: list[httpx.Request] = []
        self.cancel_completes = True
        self.auto_complete_on_poll: dict[str, dict[str, Any]] = {}
        self.download_overrides: dict[str, Any] = {}
        self.status_script: list[str] = []
        self._last_fingerprints: dict[str, str] = {}
        self.on_start: Any = None
        self.on_status_poll: Any = None

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle)

    def error(
        self,
        status: int,
        code: str,
        classification: str,
        message: str,
        *,
        retryable: bool = False,
    ) -> httpx.Response:
        return httpx.Response(
            status,
            json={
                "error": {
                    "code": code,
                    "message": message,
                    "classification": classification,
                    "error_class": classification,
                    "retryable": retryable,
                    "outcome_unknown": False,
                }
            },
        )

    def _refresh_execution(self, record: dict[str, Any]) -> None:
        for shard in record["shards"]:
            latest = shard["attempts"][-1]
            shard["state"] = latest["state"]
            shard["outcome"] = latest["outcome"]
        shards = record["shards"]
        if all(s["state"] in TERMINAL_STATES for s in shards):
            outcomes = {s["outcome"] for s in shards}
            record["state"] = "terminal"
            record["outcome"] = (
                "passed"
                if outcomes == {"passed"}
                else "cancelled"
                if "cancelled" in outcomes
                else "failed"
            )
            record["complete"] = all(
                not s["attempts"][-1]["missing_evidence"]
                and s["attempts"][-1]["outcome"] not in (None, "unknown")
                for s in shards
            )
        else:
            record["state"] = (
                "queued" if all(s["state"] == "queued" for s in shards) else "running"
            )
            record["outcome"] = None
            record["complete"] = False
        record["updated_at"] = _now()

    def _operation_result(
        self,
        record: dict[str, Any],
        identity: dict[str, Any],
        handle: str | None = None,
        *,
        state: str | None = None,
    ) -> dict[str, Any]:
        if state is None:
            if record["state"] in ("queued", "running"):
                state = "accepted" if record["state"] == "queued" else "running"
            elif record["outcome"] == "passed":
                state = "succeeded"
            elif record["outcome"] == "cancelled":
                state = "cancelled"
            else:
                state = "failed"
        return {
            "contract_version": CONTRACT_VERSION,
            "identity": identity,
            "state": state,
            "provider_handle": handle or record["execution_id"],
            "accepted_at": record["created_at"],
            "updated_at": record["updated_at"],
            "error": None,
        }

    def _start(
        self,
        body: dict[str, Any],
        *,
        rest: bool,
    ) -> httpx.Response:
        raw_spec = body["run_spec"] if rest else body["payload"]["run_spec"]
        spec = RunSpec.model_validate(raw_spec)
        digest = run_spec_sha256(spec)
        identity = body["identity"]
        if identity.get("request_sha256") != digest:
            return self.error(
                409,
                "IDEMPOTENCY_CONFLICT",
                "security_signal",
                "digest mismatch",
            )
        if spec.policy is None or spec.policy.decision != "allow":
            return self.error(
                403, "POLICY_REJECTED", "security_signal", "policy required"
            )
        resolved_digest = shard_profile_digest(
            spec, resolved_profile_digest=self.profile_digest
        )
        suite_digest = compute_suite_digest(spec, resolved_digest)
        if rest:
            shard_specs = body["shards"]
            total = len(shard_specs)
            keys = [
                compute_shard_key(
                    spec.run_id,
                    resolved_digest,
                    suite_digest,
                    s["ordinal"],
                    s["total"],
                )
                for s in shard_specs
            ]
            params_by_ord = {
                s["ordinal"]: s.get("parameters") or {} for s in shard_specs
            }
        else:
            keys = body["payload"]["shard_keys"]
            total = len(keys)
            shard_specs = [{"ordinal": i + 1, "total": total} for i in range(total)]
            params_by_ord = {}
        params_by_ord = params_by_ord or {
            s["ordinal"]: s.get("parameters") or {} for s in shard_specs
        }
        fingerprint = json.dumps(
            [
                {
                    "ordinal": s["ordinal"],
                    "total": s["total"],
                    "key": keys[i],
                    "parameters": params_by_ord.get(s["ordinal"], {}),
                }
                for i, s in enumerate(shard_specs)
            ],
            sort_keys=True,
        )
        scope = (
            spec.instance_id,
            spec.run_id,
            spec.idempotency_key,
            identity["attempt"],
        )
        self.start_bodies.append(
            ("/v1/executions" if rest else "/execution/start", body)
        )
        existing_id = self.by_scope.get(scope)
        if existing_id is not None:
            existing = self.executions[existing_id]
            if self._last_fingerprints.get(existing_id) != fingerprint:
                return self.error(
                    409,
                    "IDEMPOTENCY_CONFLICT",
                    "security_signal",
                    "shard selection mismatch",
                )
            op = self._operation_result(existing, identity)
            return httpx.Response(
                200,
                json=({"execution": existing, "duplicate": True} if rest else op),
            )

        execution_id = f"exec_{uuid4()}"
        now = _now()
        record: dict[str, Any] = {
            "execution_id": execution_id,
            "instance_id": spec.instance_id,
            "run_id": spec.run_id,
            "intent_id": spec.intent_id,
            "idempotency_key": spec.idempotency_key,
            "run_spec_sha256": digest,
            "attempt": identity["attempt"],
            "previous_execution_id": None,
            "source_key": "synthetic",
            "source_revision": spec.source.revision,
            "dependencies": [],
            "workload": "unit",
            "profile_id": self.profile_id,
            "profile_version": self.profile_version,
            "profile_digest": resolved_digest,
            "state": "running",
            "outcome": None,
            "complete": False,
            "missing_required": [],
            "cancellation_requested": False,
            "cancellation_reason": None,
            "deadline_at": None,
            "created_at": now,
            "updated_at": now,
            "shards": [],
        }
        for idx, shard_input in enumerate(shard_specs):
            ordinal = shard_input["ordinal"]
            skey = keys[idx]
            params = params_by_ord.get(ordinal, {})
            record["shards"].append(
                {
                    "shard_key": skey,
                    "ordinal": ordinal,
                    "total": total,
                    "suite_digest": suite_digest,
                    "current_attempt": identity["attempt"],
                    "state": "queued",
                    "outcome": None,
                    "parameters": params,
                    "attempts": [
                        {
                            "attempt": identity["attempt"],
                            "shard_key": skey,
                            "idempotency_key": compute_shard_idempotency_key(
                                spec.instance_id,
                                spec.run_id,
                                identity["attempt"],
                                skey,
                            ),
                            "state": "queued",
                            "outcome": None,
                            "classification": None,
                            "error_code": None,
                            "message": None,
                            "retryable": False,
                            "retry_of_execution_id": None,
                            "provision_intent": None,
                            "sandbox_id": None,
                            "session_name": f"sess-{ordinal}",
                            "exit_code": None,
                            "timed_out": False,
                            "truncated": False,
                            "started_at": now,
                            "ended_at": None,
                            "artifacts": [],
                            "missing_evidence": [],
                            "egress_denials": 0,
                            "provenance": None,
                        }
                    ],
                }
            )
        self.executions[execution_id] = record
        self.by_scope[scope] = execution_id
        self._last_fingerprints[execution_id] = fingerprint
        self._refresh_execution(record)
        if record["state"] != "terminal":
            record["state"] = "running"
            record["outcome"] = None
        if self.on_start is not None:
            self.on_start(record)
        if rest:
            return httpx.Response(202, json={"execution": record, "duplicate": False})
        return httpx.Response(200, json=self._operation_result(record, identity))

    def add_artifact(
        self,
        execution_id: str,
        ordinal: int,
        *,
        kind: str,
        name: str,
        content: bytes,
        media_type: str,
        staged_bytes: bytes | None = None,
        truncated: bool = False,
        include_download_path: bool = True,
    ) -> dict[str, Any]:
        staged = content if staged_bytes is None else staged_bytes
        sha_hex = hashlib.sha256(content).hexdigest()
        staged_hex = hashlib.sha256(staged).hexdigest()
        bare_hex = sha_hex
        self.staged_blobs[(execution_id, bare_hex)] = staged
        entry: dict[str, Any] = {
            "name": name,
            "evidence_kind": kind,
            "path": f"/qaas/out/{name}",
            "media_type": media_type,
            "size_bytes": len(content),
            "sha256": f"sha256:{sha_hex}",
            "truncated": truncated,
            "staged_sha256": f"sha256:{staged_hex}",
            "staged_size_bytes": len(staged),
        }
        if include_download_path:
            entry["download_path"] = (
                f"/v1/executions/{quote(execution_id, safe='')}/artifacts/{bare_hex}"
            )
        record = self.executions[execution_id]
        shard = record["shards"][ordinal - 1]
        shard["attempts"][-1]["artifacts"].append(entry)
        return entry

    def set_shard_result(
        self,
        execution_id: str,
        ordinal: int,
        *,
        outcome: str = "passed",
        classification: str | None = None,
        exit_code: int | None = 0,
        sandbox_id: str | None = None,
        egress_denials: int = 0,
        missing_evidence: list[str] | None = None,
        timed_out: bool = False,
        provenance_overrides: dict[str, Any] | None = None,
        artifacts: list[dict[str, Any]] | None = None,
    ) -> None:
        record = self.executions[execution_id]
        shard = record["shards"][ordinal - 1]
        att = shard["attempts"][-1]
        now = _now()
        att.update(
            {
                "state": outcome,
                "outcome": outcome,
                "classification": classification,
                "exit_code": exit_code,
                "timed_out": timed_out,
                "egress_denials": egress_denials,
                "missing_evidence": list(missing_evidence or []),
                "ended_at": now,
            }
        )
        if artifacts is not None:
            att["artifacts"] = list(artifacts)
        if sandbox_id is not None:
            att["sandbox_id"] = sandbox_id
        if outcome != "queued" and (
            sandbox_id is not None or att.get("sandbox_id") is not None
        ):
            prov = {
                "sandbox_id": att.get("sandbox_id"),
                "provision_intent_id": f"prov-{ordinal}",
                "image": self.profile_image,
                "region": "us-east-1",
                "resource_size": "small",
                "network_isolation": "ISOLATED",
                "runner_uid": 10001,
                "runner_gid": 10001,
                "egress_policy_sha256": "sha256:" + "1" * 64,
                "egress_ruleset_sha256": None,
                "toolchain": {},
                "dependencies": [],
                "source_revision": record["source_revision"],
                "suite_digest": shard["suite_digest"],
                "destroyed": True,
                "variations": [],
            }
            prov.update(provenance_overrides or {})
            att["provenance"] = prov
        self._refresh_execution(record)

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path
        auth = request.headers.get("authorization", "")
        if not auth.startswith("Bearer ") or not constant_time_token_equals(
            auth.removeprefix("Bearer ").strip(), self.token
        ):
            return self.error(401, "UNAUTHENTICATED", "security_signal", "bad token")

        if path == "/v1/profiles" and request.method == "GET":
            return httpx.Response(
                200,
                json={
                    "profiles": [
                        {
                            "profile_id": self.profile_id,
                            "version": self.profile_version,
                            "workload": "unit",
                            "image": self.profile_image,
                            "digest": self.profile_digest,
                            "network_isolation": "ISOLATED",
                            "egress_policy_ref": "egress-unit-default",
                            "toolchain": {
                                "runtime": "python",
                                "runtime_version": "3.11",
                                "browser_version": None,
                                "synthetic_data_snapshot": "sha256:" + "0" * 64,
                            },
                            "required_evidence": list(self.required_evidence),
                        }
                    ]
                },
            )

        if path == "/v1/executions" and request.method == "POST":
            body = json.loads(request.content)
            return self._start(body, rest=True)

        if path == "/execution/start" and request.method == "POST":
            body = json.loads(request.content)
            return self._start(body, rest=False)

        if path == "/execution/status" and request.method == "POST":
            body = json.loads(request.content)
            handle = body.get("provider_handle")
            record = self.executions.get(handle) if handle else None
            if record is None:
                scope = body["identity"]
                found = [
                    r
                    for r in self.executions.values()
                    if r["run_id"] == scope["run_id"]
                    and r["attempt"] == scope["attempt"]
                ]
                record = found[-1] if found else None
            if record is None:
                return self.error(
                    404, "EXECUTION_NOT_FOUND", "missing_context", "not found"
                )
            if self.on_status_poll is not None:
                self.on_status_poll(record, body["identity"])
            forced = self.status_script.pop(0) if self.status_script else None
            auto = self.auto_complete_on_poll.get(record["execution_id"])
            if auto and record["state"] not in ("terminal",):
                for ord_str, cfg in auto.items():
                    self.set_shard_result(record["execution_id"], int(ord_str), **cfg)
            state = None
            if forced:
                state = forced
            return httpx.Response(
                200,
                json=self._operation_result(
                    record,
                    body["identity"],
                    body.get("provider_handle") or record["execution_id"],
                    state=state,
                ),
            )

        if path == "/execution/cancel" and request.method == "POST":
            body = json.loads(request.content)
            self.cancel_calls.append(body)
            handle = body["identity"].get("idempotency_key")
            record = next(
                (
                    r
                    for r in self.executions.values()
                    if r["idempotency_key"] == handle
                    and r["attempt"] == body["identity"]["attempt"]
                ),
                None,
            )
            if record is not None:
                record["cancellation_requested"] = True
                if self.cancel_completes:
                    for shard in record["shards"]:
                        att = shard["attempts"][-1]
                        if shard["state"] not in TERMINAL_STATES:
                            self.set_shard_result(
                                record["execution_id"],
                                shard["ordinal"],
                                outcome="cancelled",
                                classification=None,
                                exit_code=None,
                                sandbox_id=att.get("sandbox_id") or "sbx-canc",
                            )
                    self._refresh_execution(record)
            state = (
                "cancelled"
                if record is not None and record["outcome"] == "cancelled"
                else "cancelled"
                if record is not None and self.cancel_completes
                else "running"
            )
            return httpx.Response(
                200,
                json=self._operation_result(
                    record,
                    body["identity"],
                    record["execution_id"] if record else None,
                    state=state,
                ),
            )

        if path == "/execution/reconcile" and request.method == "POST":
            body = json.loads(request.content)
            record = self.executions.get(body.get("provider_handle"))
            if record is None:
                return self.error(
                    404, "EXECUTION_NOT_FOUND", "missing_context", "not found"
                )
            return httpx.Response(
                200,
                json=self._operation_result(record, body["identity"]),
            )

        parts = path.split("/")
        if len(parts) >= 4 and parts[1:3] == ["v1", "executions"]:
            exec_id = parts[3]
            if len(parts) == 6 and parts[4] == "artifacts" and request.method == "GET":
                self.download_requests.append(request)
                override = self.download_overrides.get(
                    parts[5], self.download_overrides.get("*")
                )
                if override is not None:
                    return override
                data = self.staged_blobs.get((exec_id, parts[5]))
                if data is None:
                    return self.error(
                        404, "ARTIFACT_NOT_FOUND", "missing_context", "no bytes"
                    )
                return httpx.Response(
                    200,
                    content=data,
                    headers={
                        "Content-Type": "application/octet-stream",
                        "Content-Length": str(len(data)),
                        "X-Content-Type-Options": "nosniff",
                        "Cache-Control": "no-store",
                    },
                )
            record = self.executions.get(exec_id)
            if record is None:
                return self.error(
                    404, "EXECUTION_NOT_FOUND", "missing_context", "not found"
                )
            if len(parts) == 4 and request.method == "GET":
                return httpx.Response(200, json={"execution": record})
            if len(parts) == 5 and parts[4] == "shards" and request.method == "GET":
                return httpx.Response(
                    200,
                    json={
                        "execution_id": exec_id,
                        "shards": record["shards"],
                    },
                )
            if len(parts) == 6 and parts[4] == "artifacts" and request.method == "GET":
                self.download_requests.append(request)
                override = self.download_overrides.get(
                    parts[5], self.download_overrides.get("*")
                )
                if override is not None:
                    return override
                data = self.staged_blobs.get((exec_id, parts[5]))
                if data is None:
                    return self.error(
                        404, "ARTIFACT_NOT_FOUND", "missing_context", "no bytes"
                    )
                return httpx.Response(
                    200,
                    content=data,
                    headers={
                        "Content-Type": "application/octet-stream",
                        "Content-Length": str(len(data)),
                        "X-Content-Type-Options": "nosniff",
                        "Cache-Control": "no-store",
                    },
                )
        return self.error(404, "NOT_FOUND", "missing_context", "unknown route")


def make_spec_with_profile(
    base_spec: dict[str, Any],
    profile_digest: str,
    *,
    run_id: str,
    shard_limit: int = 2,
    include_profile_sha: bool = True,
) -> dict[str, Any]:
    from copy import deepcopy

    spec = deepcopy(base_spec)
    spec["run_id"] = run_id
    spec["intent_id"] = run_id
    spec["idempotency_key"] = f"{spec['instance_id']}:{run_id}:m1-v1"
    spec["resources"] = {
        **spec["resources"],
        "max_concurrent_shards": shard_limit,
        "shard_limit": shard_limit,
        "deadline_seconds": 1800,
    }
    spec["execution_profile"] = {
        **spec["execution_profile"],
        "sha256": profile_digest if include_profile_sha else None,
    }
    if not include_profile_sha:
        spec["execution_profile"].pop("sha256", None)
    return spec
