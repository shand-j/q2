"""Contract tests for the PRD-003 -> PRD-004 HTTP EffectProvider bridge."""

from __future__ import annotations

import json
import re
import uuid
from copy import deepcopy
from pathlib import Path
from typing import Any

import httpx
import pytest
from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

from qaas.api.config import (
    RuntimeConfigError,
    build_orchestration_service,
    load_broker_provider,
    load_runtime_settings,
)
from qaas.api.providers import UnavailableEffectProvider
from qaas.contracts.adapter_spi import IdempotencyIdentity
from qaas.contracts.canonical import (
    compute_shard_idempotency_key,
    compute_shard_key,
    run_spec_sha256,
)
from qaas.contracts.common import CONTRACT_VERSION, ErrorClass
from qaas.contracts.models import RunSpec
from qaas.deployment.errors import MissingScopedTokenError, PlaintextSecretError
from qaas.orchestration.broker_provider import (
    BrokerProviderConfig,
    HttpBrokerEffectProvider,
    constant_time_token_equals,
    normalize_policy_checked_by,
    resolve_broker_token,
)
from qaas.orchestration.models import SideEffectKind, SystemClock, deterministic_id
from qaas.orchestration.ports import DeterministicFakeProvider, EffectOutcome
from qaas.orchestration.service import TemporalOrchestrationService
from qaas.orchestration.telemetry import OrchestrationTelemetry

from .conftest import (
    REPO_ROOT,
    FakeClock,
    OrchestrationRig,
    TemporalHarness,
    make_start_payload,
)

GOLDEN_SPEC_PATH = REPO_ROOT / "tests/fixtures/contracts/valid/run-spec.json"
VECTOR_PATH = REPO_ROOT / "contracts/v1/test-vectors/runspec-v1-vector.json"
SYNTHETIC_BROKER_TOKEN = "synthetic-broker-service-token-0123456789abcdef"
FOREIGN_INSTANCE = "22222222-2222-4222-8222-222222222222"


def _load_golden_spec() -> dict[str, Any]:
    return json.loads(GOLDEN_SPEC_PATH.read_text(encoding="utf-8"))


def _load_vector() -> dict[str, Any]:
    return json.loads(VECTOR_PATH.read_text(encoding="utf-8"))


def _schema_registry() -> Registry[Any]:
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


def _spi_validator(schema_path: str) -> Draft202012Validator:
    base, _, fragment = schema_path.partition("#")
    schema_id = f"https://factory.internal/schemas/qaas/{base}"
    wrapper = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": f"{schema_id}-test-wrapper",
        "$ref": f"{schema_id}#{fragment}",
    }
    registry = _schema_registry().with_resource(
        wrapper["$id"],
        Resource.from_contents(wrapper, default_specification=DRAFT202012),
    )
    return Draft202012Validator(wrapper, registry=registry)


class _MockBroker:
    """In-process HTTP double enforcing PRD-004's schemas, auth, and key rules."""

    def __init__(
        self,
        instance_id: str,
        *,
        token: str = SYNTHETIC_BROKER_TOKEN,
        spec: dict[str, Any] | None = None,
    ) -> None:
        self.instance_id = instance_id
        self.token = token
        self.spec = spec or _load_golden_spec()
        self.requests: list[httpx.Request] = []
        self.executions: dict[str, dict[str, Any]] = {}
        self.by_scope: dict[tuple[str, str, str, int], str] = {}
        self.executions_started_total = 0
        self.cancel_calls: list[dict[str, Any]] = []
        self.reconcile_calls: list[dict[str, Any]] = []
        self.status_script: list[str] = []
        self.start_hook: Any = None
        self.status_hook: Any = None
        self.reconcile_hook: Any = None
        self.clock = SystemClock()

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle)

    def _error(
        self, status: int, code: str, classification: str, message: str
    ) -> httpx.Response:
        retryable = code in {
            "WORKLOAD_CEILING_EXCEEDED",
            "PROVIDER_THROTTLE",
            "INFRASTRUCTURE_FAILURE",
            "STATE_UNAVAILABLE",
        }
        return httpx.Response(
            status,
            json={
                "error": {
                    "code": code,
                    "message": message,
                    "retryable": retryable,
                    "classification": classification,
                    "error_class": classification,
                    "outcome_unknown": code == "UNKNOWN_OUTCOME",
                }
            },
        )

    def _operation_result(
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
        error = None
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
                    if s["outcome"] not in ("passed", "cancelled")
                ),
                None,
            )
            error = {
                "error_class": (failed or {}).get("classification")
                or "infrastructure_failure",
                "code": (failed or {}).get("error_code") or "OUTCOME_FAILED",
                "message": (failed or {}).get("message") or "execution failed",
                "retryable": False,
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
    ) -> None:
        record = self.executions[execution_id]
        shard = next(s for s in record["shards"] if s["ordinal"] == ordinal)
        now = self.clock.now_iso()
        attempt = shard["attempts"][-1]
        attempt.update(
            {
                "state": outcome,
                "outcome": outcome,
                "classification": classification,
                "error_code": error_code,
                "message": message,
                "ended_at": now,
                "missing_evidence": missing_evidence or [],
                "egress_denials": egress_denials,
                "sandbox_id": f"sbx-{ordinal:03d}",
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
                ],
                "provenance": {"destroyed": True},
            }
        )
        shard["state"] = outcome
        shard["outcome"] = outcome
        if all(
            s["state"]
            in {
                "passed",
                "failed",
                "infrastructure_failed",
                "cancelled",
                "quarantined",
                "incomplete",
            }
            for s in record["shards"]
        ):
            outcomes = {s["outcome"] for s in record["shards"]}
            record["state"] = "terminal"
            record["outcome"] = (
                "passed"
                if outcomes == {"passed"}
                else "cancelled"
                if "cancelled" in outcomes
                else "failed"
            )
            record["complete"] = record["outcome"] == "passed"
        else:
            record["state"] = "running"
            record["outcome"] = None
        record["updated_at"] = now

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path.rstrip("/") or "/"
        if path == "/healthz":
            return httpx.Response(200, json={"status": "ok"})

        auth = request.headers.get("authorization", "")
        match = re.fullmatch(r"Bearer ([^\s]+)", auth)
        if not match or not constant_time_token_equals(match.group(1), self.token):
            return self._error(401, "UNAUTHENTICATED", "security_signal", "bad token")

        if path == "/health":
            return httpx.Response(
                200,
                json={
                    "contract_version": CONTRACT_VERSION,
                    "healthy": True,
                    "checked_at": self.clock.now_iso(),
                    "capabilities": ["start", "status", "cancel", "reconcile"],
                    "error": None,
                },
            )

        body = json.loads(request.content) if request.content else {}
        if path == "/v1/executions" and request.method == "POST":
            spec = RunSpec.model_validate(body["run_spec"])
            profile_digest = spec.execution_profile.sha256 or spec.runner_image_digest
            suite_digest = spec.source.suite_digest or run_spec_sha256(spec)
            shards = body["shards"]
            total = len(shards)
            keys = [
                compute_shard_key(
                    spec.run_id, profile_digest, suite_digest, s["ordinal"], total
                )
                for s in shards
            ]
            spi_body = {
                "contract_version": CONTRACT_VERSION,
                "identity": body["identity"],
                "deadline": {"timeout_seconds": 60},
                "payload": {"run_spec": body["run_spec"], "shard_keys": keys},
            }
            response = self.handle(
                httpx.Request(
                    "POST",
                    "http://broker.internal/execution/start",
                    headers={"authorization": f"Bearer {self.token}"},
                    json=spi_body,
                )
            )
            if response.status_code != 200:
                return response
            op = response.json()
            record = self.executions[op["provider_handle"]]
            duplicate = self.executions_started_total > 0 and any(
                r.url.path == "/execution/start" for r in self.requests[:-1]
            )
            return httpx.Response(
                200 if duplicate else 202,
                json={"execution": record, "duplicate": duplicate},
            )

        if path == "/execution/start":
            validator = _spi_validator(
                "adapter-spi/v1/execution-adapter.json#/properties/start"
            )
            errors = list(validator.iter_errors(body))
            if errors:
                return self._error(
                    422, "VALIDATION_FAILED", "product_failure", errors[0].message
                )
            if self.start_hook is not None:
                hooked = self.start_hook(request, body)
                if hooked is not None:
                    return hooked
            spec = RunSpec.model_validate(body["payload"]["run_spec"])
            digest = run_spec_sha256(spec)
            if body["identity"]["request_sha256"] != digest:
                return self._error(
                    409, "IDEMPOTENCY_CONFLICT", "product_failure", "digest mismatch"
                )
            if spec.policy is None or spec.policy.decision != "allow":
                return self._error(
                    403, "POLICY_REJECTED", "security_signal", "policy required"
                )
            profile_digest = spec.execution_profile.sha256 or spec.runner_image_digest
            suite_digest = spec.source.suite_digest or digest
            keys = body["payload"]["shard_keys"]
            total = len(keys)
            for idx, key in enumerate(keys):
                if key != compute_shard_key(
                    spec.run_id, profile_digest, suite_digest, idx + 1, total
                ):
                    return self._error(
                        422,
                        "VALIDATION_FAILED",
                        "product_failure",
                        f"shard_keys[{idx}] mismatch",
                    )
            scope = (
                spec.instance_id,
                spec.run_id,
                spec.idempotency_key,
                body["identity"]["attempt"],
            )
            existing_id = self.by_scope.get(scope)
            if existing_id is not None:
                return httpx.Response(
                    200, json=self._operation_result(self.executions[existing_id])
                )
            execution_id = f"exec_{uuid.uuid4()}"
            now = self.clock.now_iso()
            record = {
                "execution_id": execution_id,
                "instance_id": spec.instance_id,
                "run_id": spec.run_id,
                "intent_id": spec.intent_id,
                "idempotency_key": spec.idempotency_key,
                "run_spec_sha256": digest,
                "attempt": body["identity"]["attempt"],
                "state": "running",
                "outcome": None,
                "complete": False,
                "missing_required": [],
                "cancellation_requested": False,
                "created_at": now,
                "updated_at": now,
                "shards": [
                    {
                        "shard_key": key,
                        "ordinal": idx + 1,
                        "total": total,
                        "state": "queued",
                        "outcome": None,
                        "attempts": [
                            {
                                "attempt": body["identity"]["attempt"],
                                "shard_key": key,
                                "idempotency_key": compute_shard_idempotency_key(
                                    spec.instance_id,
                                    spec.run_id,
                                    body["identity"]["attempt"],
                                    key,
                                ),
                                "state": "queued",
                                "outcome": None,
                                "classification": None,
                                "error_code": None,
                                "message": None,
                                "retryable": False,
                                "sandbox_id": None,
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
            return httpx.Response(200, json=self._operation_result(record))

        def _lookup(
            identity: dict[str, Any], handle: str | None
        ) -> dict[str, Any] | None:
            if handle:
                return self.executions.get(handle)
            scope = (
                identity["instance_id"],
                identity["run_id"],
                identity["idempotency_key"],
                identity["attempt"],
            )
            exec_id = self.by_scope.get(scope)
            return self.executions.get(exec_id) if exec_id else None

        if path == "/execution/status":
            errors = list(
                _spi_validator(
                    "adapter-spi/v1/common.json#/$defs/statusRequest"
                ).iter_errors(body)
            )
            if errors:
                return self._error(
                    422, "VALIDATION_FAILED", "product_failure", errors[0].message
                )
            if self.status_hook is not None:
                hooked = self.status_hook(request, body)
                if hooked is not None:
                    return hooked
            record = _lookup(body["identity"], body.get("provider_handle"))
            if record is None:
                return self._error(
                    404, "EXECUTION_NOT_FOUND", "missing_context", "not found"
                )
            forced = self.status_script.pop(0) if self.status_script else None
            return httpx.Response(
                200, json=self._operation_result(record, force_state=forced)
            )

        if path == "/execution/cancel":
            errors = list(
                _spi_validator(
                    "adapter-spi/v1/common.json#/$defs/cancelRequest"
                ).iter_errors(body)
            )
            if errors:
                return self._error(
                    422, "VALIDATION_FAILED", "product_failure", errors[0].message
                )
            record = _lookup(body["identity"], None)
            if record is None:
                return self._error(
                    404, "EXECUTION_NOT_FOUND", "missing_context", "not found"
                )
            self.cancel_calls.append(body)
            record["cancellation_requested"] = True
            if record["state"] != "terminal":
                record["state"] = "terminal"
                record["outcome"] = "cancelled"
                for shard in record["shards"]:
                    if shard["state"] not in {"passed", "failed"}:
                        shard["state"] = "cancelled"
                        shard["outcome"] = "cancelled"
                        shard["attempts"][-1]["state"] = "cancelled"
                        shard["attempts"][-1]["outcome"] = "cancelled"
                        shard["attempts"][-1]["provenance"] = {"destroyed": True}
            return httpx.Response(200, json=self._operation_result(record))

        if path == "/execution/reconcile":
            errors = list(
                _spi_validator(
                    "adapter-spi/v1/common.json#/$defs/reconcileRequest"
                ).iter_errors(body)
            )
            if errors:
                return self._error(
                    422, "VALIDATION_FAILED", "product_failure", errors[0].message
                )
            self.reconcile_calls.append(body)
            if self.reconcile_hook is not None:
                hooked = self.reconcile_hook(request, body)
                if hooked is not None:
                    return hooked
            record = _lookup(body["identity"], body.get("provider_handle"))
            if record is None:
                return self._error(
                    404, "EXECUTION_NOT_FOUND", "missing_context", "not found"
                )
            return httpx.Response(200, json=self._operation_result(record))

        exec_match = re.fullmatch(r"/v1/executions/([^/]+)(?:/(shards|logs))?", path)
        if exec_match:
            record = self.executions.get(exec_match.group(1))
            if record is None:
                return self._error(
                    404, "EXECUTION_NOT_FOUND", "missing_context", "not found"
                )
            sub = exec_match.group(2)
            if sub == "shards":
                return httpx.Response(
                    200,
                    json={
                        "execution_id": record["execution_id"],
                        "shards": record["shards"],
                    },
                )
            if sub == "logs":
                shard_key = request.url.params.get("shard_key")
                chunks = [
                    {
                        "sequence": 1,
                        "execution_id": record["execution_id"],
                        "shard_key": shard_key or record["shards"][0]["shard_key"],
                        "attempt": record["attempt"],
                        "stream": "stdout",
                        "text": "running deterministic suite\n",
                        "truncated": False,
                        "timestamp": self.clock.now_iso(),
                    }
                ]
                return httpx.Response(
                    200, json={"execution_id": record["execution_id"], "logs": chunks}
                )
            return httpx.Response(200, json={"execution": record})

        return self._error(
            404, "EXECUTION_NOT_FOUND", "missing_context", "route not found"
        )


def _config(instance_id: str, **kwargs: Any) -> BrokerProviderConfig:
    kwargs.setdefault("base_url", "http://broker.internal:8080")
    kwargs.setdefault("token_ref", "env-ref://BROKER_SERVICE_TOKEN")
    kwargs.setdefault("poll_interval_seconds", 0.001)
    kwargs.setdefault("execution_timeout_seconds", 2.0)
    return BrokerProviderConfig(instance_id=instance_id, **kwargs)


def _provider(
    broker: _MockBroker,
    **kwargs: Any,
) -> HttpBrokerEffectProvider:
    client = httpx.AsyncClient(transport=broker.transport())
    return HttpBrokerEffectProvider(
        _config(broker.instance_id),
        client=client,
        env={"BROKER_SERVICE_TOKEN": SYNTHETIC_BROKER_TOKEN},
        **kwargs,
    )


def _run_identity(spec: dict[str, Any], *, attempt: int = 1) -> IdempotencyIdentity:
    return IdempotencyIdentity(
        instance_id=spec["instance_id"],
        run_id=spec["run_id"],
        attempt=attempt,
        idempotency_key=spec["idempotency_key"],
        request_sha256=run_spec_sha256(spec),
    )


def _shard_identity(
    spec: dict[str, Any], ordinal: int = 1, total: int = 4, *, suffix: str = ""
) -> IdempotencyIdentity:
    profile_digest = spec["execution_profile"]["sha256"]
    suite_digest = spec["source"]["suite_digest"]
    shard_key = compute_shard_key(
        spec["run_id"], profile_digest, suite_digest, ordinal, total
    )
    base_idem = compute_shard_idempotency_key(
        spec["instance_id"], spec["run_id"], 1, shard_key
    )
    return IdempotencyIdentity(
        instance_id=spec["instance_id"],
        run_id=spec["run_id"],
        attempt=1,
        shard_id=f"shard-{ordinal:03d}-{shard_key.removeprefix('sha256:')[:12]}",
        idempotency_key=f"{base_idem}{suffix}",
        request_sha256=run_spec_sha256(spec),
    )


# ---------------------------------------------------------------------------
# Secret resolution, constant-time auth, and fail-closed configuration
# ---------------------------------------------------------------------------


def test_resolve_broker_token_env_ref_secret_ref_and_plaintext_rejection() -> None:
    env = {"BROKER_SERVICE_TOKEN": SYNTHETIC_BROKER_TOKEN}
    assert (
        resolve_broker_token("env-ref://BROKER_SERVICE_TOKEN", env=env)
        == SYNTHETIC_BROKER_TOKEN
    )
    assert (
        resolve_broker_token(
            "secret://railway/broker-token",
            env={},
            secret_resolver=lambda ref: (
                SYNTHETIC_BROKER_TOKEN
                if ref == "secret://railway/broker-token"
                else None
            ),
        )
        == SYNTHETIC_BROKER_TOKEN
    )
    with pytest.raises(PlaintextSecretError):
        resolve_broker_token(SYNTHETIC_BROKER_TOKEN, env=env)
    with pytest.raises(MissingScopedTokenError):
        resolve_broker_token("env-ref://BROKER_SERVICE_TOKEN", env={})
    with pytest.raises(MissingScopedTokenError):
        resolve_broker_token(
            "env-ref://BROKER_SERVICE_TOKEN", env={"BROKER_SERVICE_TOKEN": "too-short"}
        )
    with pytest.raises(MissingScopedTokenError):
        resolve_broker_token(
            "secret://railway/missing", env={}, secret_resolver=lambda _ref: None
        )


def test_broker_config_rejects_userinfo_and_plaintext_token_ref() -> None:
    with pytest.raises(ValueError, match="userinfo"):
        _config(
            "11111111-1111-4111-8111-111111111111",
            base_url="http://user:pw@broker.internal",
        )
    with pytest.raises(PlaintextSecretError):
        _config(
            "11111111-1111-4111-8111-111111111111", token_ref=SYNTHETIC_BROKER_TOKEN
        )


def test_constant_time_compare_and_policy_checked_by_normalization() -> None:
    assert constant_time_token_equals(SYNTHETIC_BROKER_TOKEN, SYNTHETIC_BROKER_TOKEN)
    assert not constant_time_token_equals(
        SYNTHETIC_BROKER_TOKEN, SYNTHETIC_BROKER_TOKEN[:-1]
    )
    assert not constant_time_token_equals("x" * 40, SYNTHETIC_BROKER_TOKEN)
    assert normalize_policy_checked_by("policy_service") == "policy-service"
    assert normalize_policy_checked_by("policy-service") == "policy-service"
    assert (
        normalize_policy_checked_by("policy-service", canonical="policy_service")
        == "policy_service"
    )


def test_load_broker_provider_fail_closed_when_unconfigured_or_plaintext(
    tmp_path: Path,
) -> None:
    from .test_entrypoint_shims import _base_env

    env = _base_env(tmp_path, test_mode=False)
    env["QAAS_DATABASE_URL"] = (
        "postgresql://qaas:pw@postgres.railway.internal:5432/qaas_app"
    )
    settings = load_runtime_settings(env)
    assert load_broker_provider(settings, env) is None
    service = build_orchestration_service(settings, env=env)
    assert isinstance(service.provider, UnavailableEffectProvider)

    with pytest.raises(MissingScopedTokenError):
        load_broker_provider(
            settings, {**env, "BROKER_BASE_URL": "http://broker.internal:8080"}
        )
    with pytest.raises(PlaintextSecretError):
        load_broker_provider(
            settings,
            {
                **env,
                "BROKER_BASE_URL": "http://broker.internal:8080",
                "BROKER_TOKEN": SYNTHETIC_BROKER_TOKEN,
            },
        )
    with pytest.raises(PlaintextSecretError):
        load_broker_provider(
            settings,
            {
                **env,
                "BROKER_BASE_URL": "http://broker.internal:8080",
                "BROKER_TOKEN_REF": SYNTHETIC_BROKER_TOKEN,
            },
        )
    with pytest.raises(RuntimeConfigError, match="invalid broker configuration"):
        load_broker_provider(
            settings, {**env, "BROKER_BASE_URL": "ftp://broker.internal"}
        )

    configured = load_broker_provider(
        settings,
        {
            **env,
            "BROKER_BASE_URL": "http://broker.internal:8080",
            "QAAS_SECRET_REFS_JSON": json.dumps(
                {"broker_service_token": "env-ref://CUSTOM_BROKER_TOKEN"}
            ),
            "CUSTOM_BROKER_TOKEN": SYNTHETIC_BROKER_TOKEN,
        },
    )
    assert isinstance(configured, HttpBrokerEffectProvider)


# ---------------------------------------------------------------------------
# Golden schema, idempotency, and lifecycle contract tests
# ---------------------------------------------------------------------------


@pytest.mark.at("AT-003-01")
async def test_provision_sandbox_matches_golden_vector_and_is_idempotent() -> None:
    spec = _load_golden_spec()
    vector = _load_vector()
    broker = _MockBroker(spec["instance_id"], spec=spec)
    provider = _provider(broker)
    identity = _shard_identity(spec, 1, 4)

    first = await provider.provision_sandbox(
        identity=identity, run_spec=spec, shard_id=identity.shard_id or ""
    )
    assert first.state == "succeeded", first.error
    assert first.provider_handle is not None and first.provider_handle.startswith(
        "exec_"
    )
    assert first.result["sandbox_vm_id"] == first.provider_handle

    second_identity = _shard_identity(spec, 2, 4)
    second = await provider.provision_sandbox(
        identity=second_identity, run_spec=spec, shard_id=second_identity.shard_id or ""
    )
    assert second.state == "succeeded"
    assert second.provider_handle == first.provider_handle
    assert broker.executions_started_total == 1

    start_requests = [r for r in broker.requests if r.url.path == "/execution/start"]
    assert len(start_requests) == 2
    sent = json.loads(start_requests[0].content)
    assert sent["identity"]["idempotency_key"] == spec["idempotency_key"]
    assert sent["identity"]["request_sha256"] == vector["run_spec_sha256"]
    assert sent["payload"]["shard_keys"][0] == vector["shard_vectors"][0]["shard_key"]
    assert sent["payload"]["run_spec"]["policy"]["checked_by"] == "policy-service"
    assert sent["payload"]["run_spec"]["authoring_profile"] is None
    assert (
        start_requests[0].headers["authorization"] == f"Bearer {SYNTHETIC_BROKER_TOKEN}"
    )
    await provider.aclose()


@pytest.mark.at("AT-003-03")
async def test_bridge_rejects_digest_cross_instance_and_arbitrary_command() -> None:
    spec = _load_golden_spec()
    broker = _MockBroker(spec["instance_id"], spec=spec)
    provider = _provider(broker)
    identity = _shard_identity(spec)

    conflict = identity.model_copy(update={"request_sha256": "sha256:" + "0" * 64})
    outcome = await provider.provision_sandbox(
        identity=conflict, run_spec=spec, shard_id=identity.shard_id or ""
    )
    assert outcome.state == "failed"
    assert outcome.error is not None
    assert outcome.error.error_class == ErrorClass.SECURITY_SIGNAL
    assert outcome.error.code == "idempotency_conflict"

    foreign = identity.model_copy(update={"instance_id": FOREIGN_INSTANCE})
    cross = await provider.provision_sandbox(
        identity=foreign, run_spec=spec, shard_id=identity.shard_id or ""
    )
    assert cross.state == "failed"
    assert (
        cross.error is not None
        and cross.error.error_class == ErrorClass.SECURITY_SIGNAL
    )

    arbitrary = await provider.start_command(
        identity=identity,
        sandbox_vm_id="exec_123",
        command="curl https://evil.example",
        term_grace_seconds=5,
    )
    assert arbitrary.state == "failed"
    assert (
        arbitrary.error is not None
        and arbitrary.error.code == "arbitrary_command_forbidden"
    )
    assert broker.requests == []
    await provider.aclose()


@pytest.mark.at("AT-003-01")
async def test_full_shard_lifecycle_translates_states_without_cancelling_siblings() -> (
    None
):
    spec = _load_golden_spec()
    broker = _MockBroker(spec["instance_id"], spec=spec)
    provider = _provider(broker)
    s1 = _shard_identity(spec, 1, 2)
    s2 = _shard_identity(spec, 2, 2)
    provider.register_shard_plan(run_id=spec["run_id"], attempt=1, shard_count=2)

    prov1 = await provider.provision_sandbox(
        identity=s1, run_spec=spec, shard_id=s1.shard_id or ""
    )
    prov2 = await provider.provision_sandbox(
        identity=s2, run_spec=spec, shard_id=s2.shard_id or ""
    )
    assert prov1.provider_handle == prov2.provider_handle
    exec_id = str(prov1.provider_handle)

    cred = await provider.issue_credentials(
        identity=s1,
        shard_id=s1.shard_id or "",
        audience="artifact-upload",
        ttl_seconds=900,
    )
    assert cred.state == "succeeded"
    assert cred.provider_handle == deterministic_id(
        "credential", spec["instance_id"], spec["run_id"], "1", s1.shard_id
    )
    uuid.UUID(str(cred.provider_handle))
    assert cred.result["secret_ref"].startswith("env-ref://")

    cmd = await provider.start_command(
        identity=s1.model_copy(
            update={"idempotency_key": f"{s1.idempotency_key}:exec"}
        ),
        sandbox_vm_id=exec_id,
        command="signed-runner-profile",
        term_grace_seconds=10,
    )
    assert cmd.state == "succeeded"
    assert cmd.result["partial_evidence_refs"] == [
        f"/v1/executions/{exec_id}/logs?shard_key={broker.executions[exec_id]['shards'][0]['shard_key']}"
    ]

    broker.status_script.extend(["running", "running"])
    broker.set_shard_outcome(exec_id, 1, "passed")
    test1 = await provider.execute_tests(
        identity=s1.model_copy(
            update={"idempotency_key": f"{s1.idempotency_key}:test"}
        ),
        sandbox_vm_id=exec_id,
        shard_id=s1.shard_id or "",
    )
    assert test1.state == "succeeded", test1.error
    assert test1.result["classification"] == "passed"
    assert any("junit_xml@sha256:" in ref for ref in test1.result["evidence_refs"])
    assert all(not ref.startswith("s3://") for ref in test1.result["evidence_refs"])

    revoked = await provider.revoke_credentials(
        identity=s1, credential_id=str(cred.provider_handle), reason="shard_completed"
    )
    destroyed = await provider.destroy_sandbox(
        identity=s1, sandbox_vm_id=exec_id, reason="shard_completed"
    )
    assert revoked.state == "succeeded" and revoked.result["revoked"] is True
    assert destroyed.state == "succeeded" and destroyed.result["destroyed"] is True
    assert broker.cancel_calls == [], (
        "completed shard cleanup must not cancel active sibling shard"
    )

    broker.set_shard_outcome(
        exec_id,
        2,
        "failed",
        classification="product_failure",
        error_code="ASSERTION_FAILED",
        message="expected 200 got 500",
    )
    test2 = await provider.execute_tests(
        identity=s2, sandbox_vm_id=exec_id, shard_id=s2.shard_id or ""
    )
    assert test2.state == "failed"
    assert test2.error is not None
    assert test2.error.error_class == ErrorClass.PRODUCT_FAILURE
    assert test2.error.code == "ASSERTION_FAILED"
    assert test2.error.outcome_unknown is False
    await provider.aclose()


@pytest.mark.at("AT-003-03")
@pytest.mark.parametrize(
    ("outcome", "classification", "egress_denials", "missing", "expected"),
    [
        ("failed", "test_failure", 0, [], ErrorClass.TEST_FAILURE),
        ("failed", "security_signal", 1, [], ErrorClass.SECURITY_SIGNAL),
        ("quarantined", None, 0, [], ErrorClass.SECURITY_SIGNAL),
        (
            "infrastructure_failed",
            "infrastructure_failure",
            0,
            [],
            ErrorClass.INFRASTRUCTURE_FAILURE,
        ),
        ("passed", None, 0, ["junit_xml"], ErrorClass.INFRASTRUCTURE_FAILURE),
        (
            "incomplete",
            "infrastructure_failure",
            0,
            ["result_json"],
            ErrorClass.INFRASTRUCTURE_FAILURE,
        ),
    ],
)
async def test_execute_tests_failure_taxonomy(
    outcome: str,
    classification: str | None,
    egress_denials: int,
    missing: list[str],
    expected: ErrorClass,
) -> None:
    spec = _load_golden_spec()
    spec["resources"]["max_concurrent_shards"] = 1
    broker = _MockBroker(spec["instance_id"], spec=spec)
    provider = _provider(broker)
    s1 = _shard_identity(spec, 1, 1)
    prov = await provider.provision_sandbox(
        identity=s1, run_spec=spec, shard_id=s1.shard_id or ""
    )
    exec_id = str(prov.provider_handle)
    broker.set_shard_outcome(
        exec_id,
        1,
        outcome,
        classification=classification,
        egress_denials=egress_denials,
        missing_evidence=missing,
    )
    result = await provider.execute_tests(
        identity=s1, sandbox_vm_id=exec_id, shard_id=s1.shard_id or ""
    )
    assert result.state == "failed"
    assert result.error is not None and result.error.error_class == expected
    await provider.aclose()


@pytest.mark.at("AT-003-02")
async def test_unknown_outcome_reconcile_uses_original_identity() -> None:
    spec = _load_golden_spec()
    spec["resources"]["max_concurrent_shards"] = 1
    broker = _MockBroker(spec["instance_id"], spec=spec)
    provider = _provider(broker)
    s1 = _shard_identity(spec, 1, 1)
    prov = await provider.provision_sandbox(
        identity=s1, run_spec=spec, shard_id=s1.shard_id or ""
    )
    exec_id = str(prov.provider_handle)
    test_identity = s1.model_copy(
        update={"idempotency_key": f"{s1.idempotency_key}:test"}
    )

    def _timeout_status(_req: httpx.Request, _body: dict[str, Any]) -> httpx.Response:
        raise httpx.ReadTimeout("simulated post-dispatch status timeout")

    broker.status_hook = _timeout_status
    timed_out = await provider.execute_tests(
        identity=test_identity, sandbox_vm_id=exec_id, shard_id=s1.shard_id or ""
    )
    assert timed_out.state == "unknown"
    assert timed_out.error is not None and timed_out.error.outcome_unknown is True
    broker.status_hook = None

    # While still running on the broker, query_by_identity must stay unknown
    # rather than reporting applied without a terminal classification.
    still_running = await provider.query_by_identity(
        identity=test_identity,
        kind=SideEffectKind.TEST_EXECUTE,
        provider_handle=exec_id,
    )
    assert still_running.state == "unknown"

    broker.status_script.append("unknown")
    broker.reconcile_hook = lambda _req, _body: httpx.Response(
        200,
        json=broker._operation_result(
            broker.executions[exec_id], force_state="running"
        ),
    )
    broker.set_shard_outcome(exec_id, 1, "passed")
    recovered = await provider.query_by_identity(
        identity=test_identity,
        kind=SideEffectKind.TEST_EXECUTE,
        provider_handle=exec_id,
    )
    assert recovered.state == "succeeded", recovered.error
    assert recovered.result["applied"] is True
    assert recovered.result["classification"] == "passed"
    assert (
        broker.reconcile_calls[0]["identity"]["idempotency_key"]
        == spec["idempotency_key"]
    )
    assert "provider_handle" in broker.reconcile_calls[0]
    await provider.aclose()


@pytest.mark.at("AT-003-02")
async def test_query_by_identity_confirms_not_applied_on_404_and_sandbox_recovery() -> (
    None
):
    spec = _load_golden_spec()
    broker = _MockBroker(spec["instance_id"], spec=spec)
    provider = _provider(broker)
    s1 = _shard_identity(spec, 1, 4)
    missing = await provider.query_by_identity(
        identity=s1, kind=SideEffectKind.SANDBOX_CREATE
    )
    assert missing.state == "succeeded"
    assert missing.result == {"found": False, "applied": False}

    prov = await provider.provision_sandbox(
        identity=s1, run_spec=spec, shard_id=s1.shard_id or ""
    )
    recovered = await provider.query_by_identity(
        identity=s1, kind=SideEffectKind.SANDBOX_CREATE
    )
    assert recovered.state == "succeeded"
    assert recovered.provider_handle == prov.provider_handle
    assert recovered.result["applied"] is True
    assert recovered.result["sandbox_vm_id"] == prov.provider_handle
    await provider.aclose()


@pytest.mark.at("AT-003-05")
async def test_cancel_and_terminate_resolve_original_identity_after_worker_restart(
    rig: OrchestrationRig,
) -> None:
    spec = _load_golden_spec()
    spec["resources"]["max_concurrent_shards"] = 1
    broker = _MockBroker(spec["instance_id"], spec=spec)
    first_provider = _provider(broker)
    s1 = _shard_identity(spec, 1, 1)
    prov = await first_provider.provision_sandbox(
        identity=s1, run_spec=spec, shard_id=s1.shard_id or ""
    )
    exec_id = str(prov.provider_handle)
    await first_provider.aclose()

    payload = make_start_payload(spec)
    from qaas.contracts.adapter_spi import StartRequest

    await rig.service.start(StartRequest.model_validate(payload))

    async def _load_spec(_iid: str, _rid: str) -> dict[str, Any] | None:
        return spec

    restarted = _provider(broker, run_spec_loader=_load_spec)
    # In-memory caches are empty; identity carries the shard key + :exec suffix.
    exec_subkey_identity = s1.model_copy(
        update={"idempotency_key": f"{s1.idempotency_key}:exec"}
    )
    term = await restarted.terminate_command(
        identity=exec_subkey_identity, command_handle=exec_id, signal="TERM"
    )
    assert term.state == "succeeded", term.error
    assert term.result["terminated"] is True
    assert (
        broker.cancel_calls[0]["identity"]["idempotency_key"] == spec["idempotency_key"]
    )
    assert "provider_handle" not in broker.cancel_calls[0]
    assert broker.cancel_calls[0]["term_grace_seconds"] == 10
    assert (
        await restarted.wait_command_stopped(
            command_handle=exec_id, timeout_seconds=0.2
        )
        is True
    )

    # Active provisioning cleanup (no command_handle) cancels the execution.
    spec2 = deepcopy(spec)
    spec2["run_id"] = str(uuid.uuid4())
    spec2["idempotency_key"] = f"{spec['instance_id']}:{spec2['run_id']}:unit-v1"
    s2 = _shard_identity(spec2, 1, 1)
    prov2 = await restarted.provision_sandbox(
        identity=s2, run_spec=spec2, shard_id=s2.shard_id or ""
    )
    destroyed = await restarted.destroy_sandbox(
        identity=s2, sandbox_vm_id=str(prov2.provider_handle), reason="cancel_requested"
    )
    assert destroyed.state == "succeeded"
    assert destroyed.result["cancel_requested"] is True
    assert (
        broker.cancel_calls[-1]["identity"]["idempotency_key"]
        == spec2["idempotency_key"]
    )
    assert (
        await restarted.wait_command_stopped(
            command_handle="cmd-unknown", timeout_seconds=0.01
        )
        is False
    )
    await restarted.aclose()


@pytest.mark.at("AT-003-02")
@pytest.mark.at("AT-003-03")
@pytest.mark.parametrize(
    ("mode", "expected_state", "expected_class", "retryable"),
    [
        ("timeout", "unknown", ErrorClass.UNKNOWN, False),
        ("503", "unknown", ErrorClass.UNKNOWN, False),
        ("409", "failed", ErrorClass.SECURITY_SIGNAL, False),
        ("422", "failed", ErrorClass.PRODUCT_FAILURE, False),
        ("401", "failed", ErrorClass.SECURITY_SIGNAL, False),
        ("429", "failed", ErrorClass.PROVIDER_THROTTLE, True),
        ("bad_json", "unknown", ErrorClass.MALFORMED_RESPONSE, False),
        ("connect_error", "failed", ErrorClass.INFRASTRUCTURE_FAILURE, True),
    ],
)
async def test_start_dispatch_error_classification(
    mode: str,
    expected_state: str,
    expected_class: ErrorClass,
    retryable: bool,
) -> None:
    spec = _load_golden_spec()
    broker = _MockBroker(spec["instance_id"], spec=spec)
    s1 = _shard_identity(spec)

    def _hook(_req: httpx.Request, _body: dict[str, Any]) -> httpx.Response:
        if mode == "timeout":
            raise httpx.ReadTimeout("post-dispatch timeout")
        if mode == "connect_error":
            raise httpx.ConnectError("connection refused")
        if mode == "503":
            return broker._error(
                503, "STATE_UNAVAILABLE", "infrastructure_failure", "db locked"
            )
        if mode == "409":
            return broker._error(
                409, "IDEMPOTENCY_CONFLICT", "product_failure", "conflict"
            )
        if mode == "422":
            return broker._error(422, "VALIDATION_FAILED", "product_failure", "bad key")
        if mode == "401":
            return broker._error(
                401, "UNAUTHENTICATED", "security_signal", "invalid token"
            )
        if mode == "429":
            return broker._error(
                429, "PROVIDER_THROTTLE", "provider_throttle", "slow down"
            )
        return httpx.Response(200, json={"unexpected": "shape"})

    broker.start_hook = _hook
    provider = _provider(broker)
    outcome = await provider.provision_sandbox(
        identity=s1, run_spec=spec, shard_id=s1.shard_id or ""
    )
    assert outcome.state == expected_state, outcome
    assert outcome.error is not None
    assert outcome.error.error_class == expected_class
    assert outcome.error.retryable is retryable
    assert outcome.error.outcome_unknown is (expected_state == "unknown")
    assert SYNTHETIC_BROKER_TOKEN not in outcome.error.message
    await provider.aclose()


@pytest.mark.at("AT-003-01")
@pytest.mark.at("AT-003-02")
async def test_finalize_artifacts_health_and_active_resource_tracking() -> None:
    spec = _load_golden_spec()
    spec["resources"]["max_concurrent_shards"] = 1
    broker = _MockBroker(spec["instance_id"], spec=spec)
    provider = _provider(broker)
    s1 = _shard_identity(spec, 1, 1)
    prov = await provider.provision_sandbox(
        identity=s1, run_spec=spec, shard_id=s1.shard_id or ""
    )
    exec_id = str(prov.provider_handle)
    broker.executions[exec_id]["shards"][0]["attempts"][-1]["sandbox_id"] = "sbx-live-1"

    active = await provider.list_active_resources(instance_id=spec["instance_id"])
    assert active.sandbox_vm_ids == ["sbx-live-1"]
    assert active.command_handles == [exec_id]
    owners = await provider.list_resource_owners(instance_id=spec["instance_id"])
    assert owners["sbx-live-1"] == spec["run_id"]
    assert (
        await provider.list_active_resources(instance_id=FOREIGN_INSTANCE)
    ).sandbox_vm_ids == []

    broker.set_shard_outcome(exec_id, 1, "passed")
    fin_identity = IdempotencyIdentity(
        instance_id=spec["instance_id"],
        run_id=spec["run_id"],
        attempt=1,
        idempotency_key=f"{spec['idempotency_key']}:finalize:1",
        request_sha256=run_spec_sha256(spec),
    )
    finalized = await provider.finalize_artifacts(
        identity=fin_identity, shards=[{"shard_id": s1.shard_id}]
    )
    assert finalized.state == "succeeded", finalized.error
    uuid.UUID(str(finalized.provider_handle))
    assert finalized.result["complete"] is True
    assert finalized.result["missing_required"] == []
    assert finalized.result["artifacts"][0]["evidence_kind"] == "junit_xml"
    assert (
        await provider.list_active_resources(instance_id=spec["instance_id"])
    ).sandbox_vm_ids == []

    health = await provider.health()
    assert health.healthy is True and health.contract_version == CONTRACT_VERSION
    notified = await provider.notify(
        identity=fin_identity, event="PROPOSED", summary="done"
    )
    assert notified.state == "failed"
    await provider.aclose()


@pytest.mark.at("AT-003-01")
async def test_temporal_workflow_with_mock_broker_completes_shards(
    temporal_env: Any,
    instance_config: Any,
    base_run_spec: dict[str, Any],
) -> None:
    from qaas.orchestration.db import InMemoryOrchestrationStore

    spec = {
        **base_run_spec,
        "run_id": str(uuid.uuid4()),
        "resources": {**base_run_spec["resources"], "max_concurrent_shards": 2},
    }
    spec["idempotency_key"] = f"{instance_config.instance_id}:{spec['run_id']}:unit-v1"
    broker = _MockBroker(instance_config.instance_id, spec=spec)

    original_handle = broker.handle

    def _auto_pass(request: httpx.Request) -> httpx.Response:
        response = original_handle(request)
        if request.url.path == "/execution/start" and response.status_code == 200:
            exec_id = response.json()["provider_handle"]
            for ordinal in (1, 2):
                broker.set_shard_outcome(exec_id, ordinal, "passed")
        return response

    async def _notifier(
        _identity: IdempotencyIdentity, _event: str, _summary: str
    ) -> EffectOutcome:
        return EffectOutcome(
            state="succeeded", provider_handle="ntf-bridge", result={"delivered": True}
        )

    broker_transport = httpx.MockTransport(_auto_pass)
    provider = HttpBrokerEffectProvider(
        _config(instance_config.instance_id),
        client=httpx.AsyncClient(transport=broker_transport),
        env={"BROKER_SERVICE_TOKEN": SYNTHETIC_BROKER_TOKEN},
        notifier=_notifier,
        clock=FakeClock(),
    )
    store = InMemoryOrchestrationStore()
    clock = FakeClock()
    service = TemporalOrchestrationService(
        instance_config=instance_config,
        store=store,
        provider=provider,
        telemetry=OrchestrationTelemetry.noop(),
        clock=clock,
    )
    rig = OrchestrationRig(
        service=service,
        store=store,
        provider=DeterministicFakeProvider(),
        telemetry=service.telemetry,
        clock=clock,
        instance_config=instance_config,
        base_spec=base_run_spec,
    )
    harness = TemporalHarness(temporal_env, rig, task_queue="qaas-broker-e2e")
    try:
        await harness.start_worker()
        handle = await harness.start_run(spec)
        result = await handle.result()
        assert result["state"] == "PROPOSED", result
        assert result["all_passed"] is True
        assert broker.executions_started_total == 1
        record = next(iter(broker.executions.values()))
        assert [s["ordinal"] for s in record["shards"]] == [1, 2]
        assert [s["outcome"] for s in record["shards"]] == ["passed", "passed"]
        shards = await store.list_shards(instance_config.instance_id, spec["run_id"])
        assert sorted(s.ordinal for s in shards) == [1, 2]
        assert all(s.classification == "passed" for s in shards)
        assert all(s.sandbox_vm_id == record["execution_id"] for s in shards)
        assert (
            await provider.list_active_resources(
                instance_id=instance_config.instance_id
            )
        ).sandbox_vm_ids == []
    finally:
        await harness.close()
        await provider.aclose()


@pytest.mark.at("AT-003-01")
async def test_v1_executions_explicit_parameters_and_context_manager_close() -> None:
    spec = _load_golden_spec()
    broker = _MockBroker(spec["instance_id"], spec=spec)
    async with HttpBrokerEffectProvider(
        _config(spec["instance_id"]),
        client=httpx.AsyncClient(transport=broker.transport()),
        env={"BROKER_SERVICE_TOKEN": SYNTHETIC_BROKER_TOKEN},
        shard_parameters={"unit-python": {1: {"suite_path": "tests/unit"}}},
    ) as provider:
        s1 = _shard_identity(spec, 1, 1)
        outcome = await provider.provision_sandbox(
            identity=s1, run_spec=spec, shard_id=s1.shard_id or ""
        )
        assert outcome.state == "succeeded", outcome.error
        assert any(r.url.path == "/v1/executions" for r in broker.requests)
        rest_start = next(r for r in broker.requests if r.url.path == "/v1/executions")
        sent = json.loads(rest_start.content)
        assert len(sent["shards"]) == 4
        assert sent["shards"][0] == {
            "ordinal": 1,
            "total": 4,
            "parameters": {"suite_path": "tests/unit"},
        }
        assert [s["ordinal"] for s in sent["shards"]] == [1, 2, 3, 4]


@pytest.mark.at("AT-003-02")
async def test_query_by_identity_per_kind_and_active_cleanup_paths() -> None:
    spec = _load_golden_spec()
    spec["resources"]["max_concurrent_shards"] = 1
    broker = _MockBroker(spec["instance_id"], spec=spec)
    provider = _provider(broker)
    s1 = _shard_identity(spec, 1, 1)

    for kind in (SideEffectKind.SANDBOX_DESTROY, SideEffectKind.CREDENTIAL_REVOKE):
        absent = await provider.query_by_identity(identity=s1, kind=kind)
        assert absent.state == "succeeded"
        assert absent.result == {"found": False, "applied": True}

    prov = await provider.provision_sandbox(
        identity=s1, run_spec=spec, shard_id=s1.shard_id or ""
    )
    assert prov.state == "succeeded"

    cmd_queued = await provider.query_by_identity(
        identity=s1, kind=SideEffectKind.COMMAND_START
    )
    assert cmd_queued.result["applied"] is False

    cred = await provider.query_by_identity(
        identity=s1, kind=SideEffectKind.CREDENTIAL_ISSUE
    )
    assert cred.result["applied"] is True
    assert cred.result["credential_id"] == deterministic_id(
        "credential", spec["instance_id"], spec["run_id"], "1", s1.shard_id
    )

    fin_active = await provider.query_by_identity(
        identity=s1, kind=SideEffectKind.ARTIFACT_FINALIZE
    )
    assert fin_active.state == "unknown"

    # Revoking while still active requests execution cancellation.
    revoked = await provider.revoke_credentials(
        identity=s1, credential_id=str(cred.provider_handle), reason="ttl_expired"
    )
    assert revoked.state == "succeeded"
    assert revoked.result["cancel_requested"] is True
    assert (
        broker.cancel_calls[-1]["identity"]["idempotency_key"]
        == spec["idempotency_key"]
    )

    cmd_after = await provider.query_by_identity(
        identity=s1, kind=SideEffectKind.COMMAND_START
    )
    assert cmd_after.state == "succeeded"
    await provider.aclose()


@pytest.mark.at("AT-003-02")
async def test_wait_command_stopped_timeout_and_missing_handles() -> None:
    spec = _load_golden_spec()
    spec["resources"]["max_concurrent_shards"] = 1
    broker = _MockBroker(spec["instance_id"], spec=spec)
    provider = _provider(broker)
    s1 = _shard_identity(spec, 1, 1)
    prov = await provider.provision_sandbox(
        identity=s1, run_spec=spec, shard_id=s1.shard_id or ""
    )
    exec_id = str(prov.provider_handle)
    assert (
        await provider.wait_command_stopped(
            command_handle=exec_id, timeout_seconds=0.005
        )
        is False
    )
    assert (
        await provider.wait_command_stopped(
            command_handle="exec_missing", timeout_seconds=0.01
        )
        is True
    )
    start_missing = await provider.start_command(
        identity=s1,
        sandbox_vm_id="exec_missing",
        command="signed-runner-profile",
        term_grace_seconds=5,
    )
    assert start_missing.state == "failed"
    cred_missing = await provider.issue_credentials(
        identity=s1,
        shard_id=s1.shard_id or "",
        audience="artifact-upload",
        ttl_seconds=60,
    )
    assert cred_missing.state == "succeeded"
    await provider.aclose()
