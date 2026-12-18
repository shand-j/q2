"""Round-2 regression tests for PRD-003 -> PRD-004 HTTP bridge invariants."""

from __future__ import annotations

import copy
import json
import shutil
import subprocess
import uuid
from pathlib import Path
from typing import Any

import httpx
import pytest

from qaas.api.config import load_broker_provider, load_runtime_settings
from qaas.contracts.adapter_spi import (
    CancelRequest,
    IdempotencyIdentity,
    ReconcileRequest,
    StatusRequest,
)
from qaas.contracts.canonical import (
    compute_shard_idempotency_key,
    compute_shard_key,
    run_spec_sha256,
)
from qaas.contracts.common import CONTRACT_VERSION, ErrorClass
from qaas.contracts.models import RunSpec
from qaas.orchestration.broker_provider import (
    BrokerProviderConfig,
    HttpBrokerEffectProvider,
)
from qaas.orchestration.db import InMemoryOrchestrationStore
from qaas.orchestration.models import SideEffectKind
from qaas.orchestration.reconcile import shard_identity as rec_identity

from ._r2_broker_double import (
    REPO_ROOT,
    R2StrictBroker,
    load_golden_spec,
    reference_suite_digest,
)


def _cfg(instance_id: str, **kw: Any) -> BrokerProviderConfig:
    kw.setdefault("base_url", "http://broker.internal:8080")
    kw.setdefault("token_ref", "env-ref://BROKER_SERVICE_TOKEN")
    kw.setdefault("poll_interval_seconds", 0.001)
    kw.setdefault("execution_timeout_seconds", 0.4)
    return BrokerProviderConfig(instance_id=instance_id, **kw)


def _provider(
    broker: R2StrictBroker,
    *,
    client: httpx.AsyncClient | None = None,
    **kw: Any,
) -> HttpBrokerEffectProvider:
    return HttpBrokerEffectProvider(
        _cfg(broker.instance_id, **kw.pop("config_overrides", {})),
        client=client or httpx.AsyncClient(transport=broker.transport()),
        env={"BROKER_SERVICE_TOKEN": broker.token},
        **kw,
    )


def _shard_key_inputs(spec: dict[str, Any], ordinal: int, total: int) -> str:
    parsed = RunSpec.model_validate(spec)
    profile_digest = parsed.execution_profile.sha256 or ""
    suite_digest = reference_suite_digest(parsed, profile_digest)
    return compute_shard_key(
        spec["run_id"], profile_digest, suite_digest, ordinal, total
    )


def _shard_identity(
    spec: dict[str, Any],
    ordinal: int = 1,
    total: int = 1,
    *,
    suffix: str = "",
) -> IdempotencyIdentity:
    key = _shard_key_inputs(spec, ordinal, total)
    idem = compute_shard_idempotency_key(spec["instance_id"], spec["run_id"], 1, key)
    return IdempotencyIdentity(
        instance_id=spec["instance_id"],
        run_id=spec["run_id"],
        attempt=1,
        shard_id=f"shard-{ordinal:03d}-{key.removeprefix('sha256:')[:12]}",
        idempotency_key=f"{idem}{suffix}",
        request_sha256=run_spec_sha256(spec),
    )


def _run_identity(spec: dict[str, Any]) -> IdempotencyIdentity:
    return IdempotencyIdentity(
        instance_id=spec["instance_id"],
        run_id=spec["run_id"],
        attempt=1,
        idempotency_key=spec["idempotency_key"],
        request_sha256=run_spec_sha256(spec),
    )


# ---------------------------------------------------------------------------
# F1 / B1: wire serialization and confirmed-only termination
# ---------------------------------------------------------------------------


def test_dump_spi_request_omits_unset_optionals_but_preserves_run_spec_nulls() -> None:
    from qaas.orchestration.broker_provider import _dump_spi_request

    ident = IdempotencyIdentity(
        instance_id="11111111-1111-4111-8111-111111111111",
        run_id="33333333-3333-4333-8333-333333333333",
        attempt=1,
        idempotency_key="run-key-123456",
        request_sha256=None,
    )
    for model in (
        StatusRequest(
            contract_version=CONTRACT_VERSION, identity=ident, provider_handle=None
        ),
        CancelRequest(
            contract_version=CONTRACT_VERSION,
            identity=ident,
            reason="test",
            term_grace_seconds=1,
        ),
        ReconcileRequest(
            contract_version=CONTRACT_VERSION,
            identity=ident,
            provider_handle=None,
            reason="test",
        ),
    ):
        body = _dump_spi_request(model)
        assert "request_sha256" not in body["identity"]
        assert "provider_handle" not in body
        json.dumps(body)

    raw_spec = load_golden_spec()
    raw_spec["event_id"] = None
    raw_spec["context_manifest"] = None
    spec = RunSpec.model_validate(raw_spec)
    wire = spec.canonical_wire_dict()
    for key in ("event_id", "context_manifest", "authoring_profile"):
        assert key in wire and wire[key] is None


@pytest.mark.parametrize("op", ["status", "cancel", "reconcile"])
async def test_bare_identity_without_digest_never_sends_json_null_or_fails_422(
    op: str,
) -> None:
    spec = load_golden_spec()
    broker = R2StrictBroker(spec["instance_id"], spec=spec)
    seeder = _provider(broker)
    s1 = _shard_identity(spec, 1, 1)
    prov = await seeder.provision_sandbox(
        identity=s1, run_spec=spec, shard_id=s1.shard_id or ""
    )
    assert prov.state == "succeeded", prov.error
    exec_id = str(prov.provider_handle)
    await seeder.aclose()

    # Fresh provider with no cached RunSpec and no loader: digest genuinely unknown.
    provider = _provider(broker)
    bare = rec_identity(
        instance_id=spec["instance_id"],
        run_id=spec["run_id"],
        attempt=1,
        shard_id=s1.shard_id,
        idempotency_key=s1.idempotency_key,
    )
    assert bare.request_sha256 is None
    broker.requests.clear()
    broker.status_calls.clear()
    broker.cancel_calls.clear()
    broker.reconcile_calls.clear()

    if op == "status":
        outcome = await provider.terminate_command(
            identity=bare, command_handle=exec_id, signal="TERM"
        )
        assert broker.cancel_calls, "cancel must reach broker after status check"
    elif op == "cancel":
        outcome = await provider.cancel_execution(
            identity=bare, reason="user_cancel", provider_handle=exec_id
        )
        assert broker.cancel_calls
    else:
        broker.executions[exec_id]["outcome"] = "unknown"
        broker.executions[exec_id]["state"] = "reconciling"
        outcome = await provider.query_by_identity(
            identity=bare, kind=SideEffectKind.SANDBOX_CREATE, provider_handle=exec_id
        )
        assert broker.reconcile_calls, "reconcile must reach broker"

    assert outcome.state == "succeeded", outcome.error
    for req in broker.requests:
        if req.method != "POST" or req.url.path == "/execution/start":
            continue
        body = json.loads(req.content)
        assert not (
            "request_sha256" in body["identity"]
            and body["identity"]["request_sha256"] is None
        ), f"request_sha256 serialized as null on {req.url.path}: {body}"
    if broker.cancel_calls:
        assert "provider_handle" not in broker.cancel_calls[-1]
        assert (
            broker.cancel_calls[-1]["identity"]["idempotency_key"]
            == spec["idempotency_key"]
        )
    await provider.aclose()


async def test_start_preserves_explicit_run_spec_nulls() -> None:
    spec = load_golden_spec()
    spec["event_id"] = None
    spec["context_manifest"] = None
    broker = R2StrictBroker(spec["instance_id"], spec=spec)
    provider = _provider(broker)
    s1 = _shard_identity(spec, 1, 1)
    prov = await provider.provision_sandbox(
        identity=s1, run_spec=spec, shard_id=s1.shard_id or ""
    )
    assert prov.state == "succeeded", prov.error
    sent_spec = broker.start_requests[-1]["payload"]["run_spec"]
    for key in ("event_id", "context_manifest", "authoring_profile"):
        assert key in sent_spec and sent_spec[key] is None
    await provider.aclose()


async def test_terminate_command_only_reports_terminated_when_broker_stops() -> None:
    spec = load_golden_spec()
    broker = R2StrictBroker(spec["instance_id"], spec=spec)
    broker.cancel_mode = "async"
    provider = _provider(broker)
    s1 = _shard_identity(spec, 1, 1)
    prov = await provider.provision_sandbox(
        identity=s1, run_spec=spec, shard_id=s1.shard_id or ""
    )
    exec_id = str(prov.provider_handle)
    broker.set_running(exec_id, 1)
    await provider.start_command(
        identity=s1,
        sandbox_vm_id=exec_id,
        command="signed-runner-profile",
        term_grace_seconds=10,
    )

    term = await provider.terminate_command(
        identity=s1, command_handle=exec_id, signal="TERM"
    )
    assert term.state == "succeeded", term.error
    assert term.result["terminated"] is False
    assert broker.cancel_calls[-1]["term_grace_seconds"] > 0

    broker.complete_cancellation(exec_id)
    stopped = await provider.terminate_command(
        identity=s1, command_handle=exec_id, signal="TERM"
    )
    assert stopped.state == "succeeded"
    assert stopped.result["terminated"] is True

    spec2 = copy.deepcopy(spec)
    spec2["run_id"] = str(uuid.uuid4())
    spec2["idempotency_key"] = f"{spec['instance_id']}:{spec2['run_id']}:unit-v1"
    s2 = _shard_identity(spec2, 1, 1)
    prov2 = await provider.provision_sandbox(
        identity=s2, run_spec=spec2, shard_id=s2.shard_id or ""
    )
    exec2 = str(prov2.provider_handle)
    broker.push_fault(
        "/execution/cancel",
        broker.error_response(
            503, "STATE_UNAVAILABLE", "infrastructure_failure", "down"
        ),
    )
    failed = await provider.terminate_command(
        identity=s2, command_handle=exec2, signal="TERM"
    )
    assert failed.state != "succeeded"
    assert failed.result.get("terminated") is not True

    spec3 = copy.deepcopy(spec)
    spec3["run_id"] = str(uuid.uuid4())
    spec3["idempotency_key"] = f"{spec['instance_id']}:{spec3['run_id']}:unit-v1"
    s3 = _shard_identity(spec3, 1, 1)
    prov3 = await provider.provision_sandbox(
        identity=s3, run_spec=spec3, shard_id=s3.shard_id or ""
    )
    exec3 = str(prov3.provider_handle)
    broker.push_fault(
        "/execution/status",
        broker.error_response(
            503, "STATE_UNAVAILABLE", "infrastructure_failure", "down"
        ),
    )
    status_failed = await provider.terminate_command(
        identity=s3, command_handle=exec3, signal="TERM"
    )
    assert status_failed.state != "succeeded"
    assert status_failed.result.get("terminated") is not True
    await provider.aclose()


# ---------------------------------------------------------------------------
# F4: pre-dispatch run_spec vs identity binding
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    [
        "instance_id",
        "run_id",
        "idempotency_key",
        "intent_id_attribute",
        "intent_id_stored",
    ],
)
@pytest.mark.parametrize("with_digest", [False, True])
async def test_f4_mismatched_run_spec_identity_rejected_before_any_http_dispatch(
    case: str, with_digest: bool
) -> None:
    spec = load_golden_spec()
    other = copy.deepcopy(spec)
    expected_instance = spec["instance_id"]
    kwargs: dict[str, Any] = {}
    identity = _run_identity(spec)
    if not with_digest:
        identity = identity.model_copy(update={"request_sha256": None})
    if case == "instance_id":
        other["instance_id"] = "22222222-2222-4222-8222-222222222222"
        other["source"]["instance_id"] = other["instance_id"]
        other["idempotency_key"] = f"{other['instance_id']}:{other['run_id']}:unit-v1"
    elif case == "run_id":
        other["run_id"] = str(uuid.uuid4())
        other["idempotency_key"] = f"{other['instance_id']}:{other['run_id']}:unit-v1"
    elif case == "idempotency_key":
        other["idempotency_key"] = f"{other['instance_id']}:{uuid.uuid4()}:other"
    elif case == "intent_id_attribute":
        other["intent_id"] = str(uuid.uuid4())
        identity.__dict__["intent_id"] = other["intent_id"]
    elif case == "intent_id_stored":
        other["intent_id"] = str(uuid.uuid4())

        async def _load_stored(iid: str, rid: str) -> dict[str, Any] | None:
            if iid == spec["instance_id"] and rid == spec["run_id"]:
                return spec
            return None

        kwargs["run_spec_loader"] = _load_stored
    elif case == "request_sha256":
        identity = identity.model_copy(update={"request_sha256": "sha256:" + "b" * 64})
    elif case == "source_instance":
        other["source"]["instance_id"] = "22222222-2222-4222-8222-222222222222"

    broker = R2StrictBroker(expected_instance, spec=spec)
    provider = _provider(broker, **kwargs)
    outcome = await provider.provision_sandbox(
        identity=identity, run_spec=other, shard_id="shard-001-abcdef123456"
    )
    assert outcome.state == "failed", f"{case}: {outcome}"
    assert outcome.error is not None
    assert outcome.error.error_class == ErrorClass.SECURITY_SIGNAL
    post_paths = [r.url.path for r in broker.requests if r.method == "POST"]
    assert post_paths == [], f"{case} dispatched HTTP POSTs: {post_paths}"
    if case == "run_id":
        assert (spec["instance_id"], other["run_id"]) not in provider._run_specs
    await provider.aclose()


async def test_f4_digest_mismatch_and_source_scope_fail_closed() -> None:
    spec = load_golden_spec()
    broker = R2StrictBroker(spec["instance_id"], spec=spec)
    provider = _provider(broker)
    ident = _run_identity(spec).model_copy(
        update={"request_sha256": "sha256:" + "b" * 64}
    )
    out1 = await provider.provision_sandbox(
        identity=ident, run_spec=spec, shard_id="shard-001-abcdef123456"
    )
    assert out1.state == "failed"
    assert out1.error is not None
    assert out1.error.error_class == ErrorClass.SECURITY_SIGNAL

    other = copy.deepcopy(spec)
    other["source"]["instance_id"] = "22222222-2222-4222-8222-222222222222"
    out2 = await provider.provision_sandbox(
        identity=_run_identity(spec).model_copy(update={"request_sha256": None}),
        run_spec=other,
        shard_id="shard-001-abcdef123456",
    )
    assert out2.state == "failed"
    assert [r.url.path for r in broker.requests if r.method == "POST"] == []
    await provider.aclose()


async def test_f4_production_shard_idempotency_key_still_accepted() -> None:
    spec = load_golden_spec()
    spec["resources"]["max_concurrent_shards"] = 2
    broker = R2StrictBroker(spec["instance_id"], spec=spec)
    provider = _provider(broker)
    provider.register_shard_plan(run_id=spec["run_id"], attempt=1, shard_count=2)
    shard_key = _shard_key_inputs(spec, 1, 2)
    s1 = IdempotencyIdentity(
        instance_id=spec["instance_id"],
        run_id=spec["run_id"],
        attempt=1,
        shard_id=f"shard-001-{shard_key.removeprefix('sha256:')[:12]}",
        idempotency_key=compute_shard_idempotency_key(
            spec["instance_id"], spec["run_id"], 1, shard_key
        ),
        request_sha256=run_spec_sha256(spec),
    )
    outcome = await provider.provision_sandbox(
        identity=s1, run_spec=spec, shard_id=s1.shard_id or ""
    )
    assert outcome.state == "succeeded", outcome.error
    assert broker.executions_started_total == 1
    await provider.aclose()


# ---------------------------------------------------------------------------
# F5: broker-returned identity verification before caching or reporting success
# ---------------------------------------------------------------------------


def _spoof_op_result(
    response: httpx.Response, **identity_updates: Any
) -> httpx.Response:
    payload = response.json()
    payload["identity"].update(identity_updates)
    return httpx.Response(200, json=payload)


@pytest.mark.parametrize(
    "field", ["run_id", "idempotency_key", "attempt", "request_sha256"]
)
async def test_f5_start_response_identity_mismatch_never_cached_or_succeeded(
    field: str,
) -> None:
    spec = load_golden_spec()
    broker = R2StrictBroker(spec["instance_id"], spec=spec)
    provider = _provider(broker)
    s1 = _shard_identity(spec, 1, 1)

    def _hook(req: httpx.Request, resp: httpx.Response) -> httpx.Response | None:
        if req.url.path == "/execution/start" and resp.status_code == 200:
            update: dict[str, Any]
            if field == "run_id":
                update = {
                    "run_id": str(uuid.uuid4()),
                    "idempotency_key": "foreign-key-999999",
                }
            elif field == "idempotency_key":
                update = {"idempotency_key": "spoofed-run-idem-key-1234"}
            elif field == "attempt":
                update = {"attempt": 2}
            else:
                update = {"request_sha256": "sha256:" + "0" * 64}
            return _spoof_op_result(resp, **update)
        return None

    broker.hooks.append(_hook)
    outcome = await provider.provision_sandbox(
        identity=s1, run_spec=spec, shard_id=s1.shard_id or ""
    )
    assert outcome.state == "failed", outcome
    assert outcome.error is not None
    assert outcome.error.error_class == ErrorClass.SECURITY_SIGNAL
    assert (spec["instance_id"], spec["run_id"], 1) not in provider._executions
    await provider.aclose()


@pytest.mark.parametrize(
    "path", ["/execution/status", "/execution/cancel", "/execution/reconcile"]
)
async def test_f5_status_cancel_reconcile_identity_mismatch_rejected(path: str) -> None:
    spec = load_golden_spec()
    broker = R2StrictBroker(spec["instance_id"], spec=spec)
    provider = _provider(broker)
    s1 = _shard_identity(spec, 1, 1)
    prov = await provider.provision_sandbox(
        identity=s1, run_spec=spec, shard_id=s1.shard_id or ""
    )
    assert prov.state == "succeeded"
    exec_id = str(prov.provider_handle)
    broker.set_running(exec_id, 1)

    def _hook(req: httpx.Request, resp: httpx.Response) -> httpx.Response | None:
        if req.url.path == path and resp.status_code == 200:
            return _spoof_op_result(resp, run_id=str(uuid.uuid4()))
        return None

    broker.hooks.append(_hook)
    if path == "/execution/status":
        outcomes = [
            await provider.issue_credentials(
                identity=s1,
                shard_id=s1.shard_id or "",
                audience="artifact-upload",
                ttl_seconds=60,
            ),
            await provider.start_command(
                identity=s1,
                sandbox_vm_id=exec_id,
                command="signed-runner-profile",
                term_grace_seconds=5,
            ),
            await provider.execute_tests(
                identity=s1, sandbox_vm_id=exec_id, shard_id=s1.shard_id or ""
            ),
            await provider.query_by_identity(
                identity=s1, kind=SideEffectKind.SANDBOX_CREATE
            ),
        ]
    elif path == "/execution/cancel":
        outcomes = [
            await provider.cancel_execution(
                identity=s1, reason="cancel", provider_handle=exec_id
            )
        ]
    else:
        broker.executions[exec_id]["outcome"] = "unknown"
        broker.executions[exec_id]["state"] = "reconciling"
        outcomes = [
            await provider.query_by_identity(
                identity=s1, kind=SideEffectKind.SANDBOX_CREATE, provider_handle=exec_id
            )
        ]

    for outcome in outcomes:
        assert outcome.state == "failed", (path, outcome)
        assert outcome.error is not None
        assert outcome.error.error_class == ErrorClass.SECURITY_SIGNAL
    await provider.aclose()


async def test_f5_get_execution_view_mismatch_rejected() -> None:
    spec = load_golden_spec()
    broker = R2StrictBroker(spec["instance_id"], spec=spec)
    provider = _provider(broker)
    s1 = _shard_identity(spec, 1, 1)
    prov = await provider.provision_sandbox(
        identity=s1, run_spec=spec, shard_id=s1.shard_id or ""
    )
    exec_id = str(prov.provider_handle)
    broker.set_running(exec_id, 1)

    def _hook(req: httpx.Request, resp: httpx.Response) -> httpx.Response | None:
        if req.url.path == f"/v1/executions/{exec_id}" and resp.status_code == 200:
            payload = resp.json()
            payload["execution"]["run_id"] = str(uuid.uuid4())
            payload["execution"]["state"] = "terminal"
            payload["execution"]["outcome"] = "cancelled"
            return httpx.Response(200, json=payload)
        return None

    broker.hooks.append(_hook)
    destroyed = await provider.destroy_sandbox(
        identity=s1, sandbox_vm_id=exec_id, reason="cancel"
    )
    assert destroyed.state == "failed", destroyed
    assert destroyed.error is not None
    assert destroyed.error.error_class == ErrorClass.SECURITY_SIGNAL
    assert (
        await provider.wait_command_stopped(
            command_handle=exec_id, timeout_seconds=0.01
        )
        is False
    )
    await provider.aclose()


# ---------------------------------------------------------------------------
# F6: computeSuiteDigest cross-language parity and missing suite_digest start
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "variant", ["with_both", "missing_suite", "missing_both", "explicit_null_sha"]
)
def test_f6_compute_suite_digest_and_shard_key_parity_with_node(variant: str) -> None:
    from qaas.orchestration.sharding import compute_suite_digest, shard_key_for

    node = shutil.which("node")
    assert node is not None, "Node.js is required for cross-language parity vectors"

    raw = load_golden_spec()
    raw["run_id"] = str(uuid.uuid4())
    raw["intent_id"] = str(uuid.uuid4())
    raw["idempotency_key"] = f"{raw['instance_id']}:{raw['run_id']}:parity-v1"
    if variant in ("missing_suite", "missing_both"):
        raw["source"].pop("suite_digest", None)
    if variant == "missing_both":
        raw["execution_profile"].pop("sha256", None)
    if variant == "explicit_null_sha":
        raw["source"].pop("suite_digest", None)
        raw["execution_profile"]["sha256"] = None

    spec = RunSpec.model_validate(raw)
    wire = spec.canonical_wire_dict()
    profile_digest_arg = (
        "sha256:" + "c" * 64
        if variant == "missing_both"
        else (spec.execution_profile.sha256 or "")
    )
    py_suite = compute_suite_digest(spec, profile_digest_arg)
    py_key = shard_key_for(
        spec, ordinal=2, total=4, resolved_profile_digest=profile_digest_arg
    )

    verifier = REPO_ROOT / "scripts/contracts/verify_runspec_vector.mjs"
    js = verifier.read_text(encoding="utf-8")
    fn = js[js.index("function canonicalJson") : js.index("const sha256Digest")]
    script = (
        fn
        + '\nimport { createHash } from "node:crypto";'
        + """
function sha256Digest(s) {
  return "sha256:" + createHash("sha256").update(s, "utf8").digest("hex");
}
function canonicalSha256(v) { return sha256Digest(canonicalJson(v)); }
function computeSuiteDigest(runSpec, profileDigest) {
  if (runSpec.source.suite_digest) return runSpec.source.suite_digest;
  return canonicalSha256({
    repository: runSpec.source.repository,
    revision: runSpec.source.revision,
    profile_digest: profileDigest,
    execution_profile: runSpec.execution_profile,
    acceptance_profile: runSpec.acceptance_profile,
  });
}
function computeShardKey(runId, profileDigest, suiteDigest, ordinal, total) {
  return canonicalSha256([runId, profileDigest, suiteDigest, ordinal, total]);
}
const input = JSON.parse(process.argv[1]);
const sd = computeSuiteDigest(input.spec, input.profile_digest);
const sk = computeShardKey(input.spec.run_id, input.profile_digest, sd, 2, 4);
console.log(JSON.stringify({ suite_digest: sd, shard_key: sk }));
"""
    )
    out = subprocess.run(
        [
            node,
            "--input-type=module",
            "-e",
            script,
            json.dumps({"spec": wire, "profile_digest": profile_digest_arg}),
        ],
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    js_result = json.loads(out.stdout)
    assert py_suite == js_result["suite_digest"]
    assert py_suite == reference_suite_digest(spec, profile_digest_arg)
    assert py_key == js_result["shard_key"]
    if variant.startswith("missing"):
        assert py_suite != run_spec_sha256(spec)


@pytest.mark.parametrize("omit_profile_sha", [False, True])
async def test_f6_missing_suite_digest_start_matches_prd004_shard_keys(
    omit_profile_sha: bool,
) -> None:
    spec = load_golden_spec()
    del spec["source"]["suite_digest"]
    if omit_profile_sha:
        del spec["execution_profile"]["sha256"]
    spec["run_id"] = str(uuid.uuid4())
    spec["intent_id"] = str(uuid.uuid4())
    spec["idempotency_key"] = f"{spec['instance_id']}:{spec['run_id']}:unit-v1"
    spec["resources"]["max_concurrent_shards"] = 1
    broker = R2StrictBroker(spec["instance_id"], spec=spec)
    signed_profile_digest = "sha256:" + "d" * 64
    broker.profile_digests[spec["execution_profile"]["profile_id"]] = (
        signed_profile_digest
        if omit_profile_sha
        else spec["execution_profile"]["sha256"]
    )
    provider = _provider(broker)
    provider.register_shard_plan(run_id=spec["run_id"], attempt=1, shard_count=1)
    s1 = _shard_identity(spec, 1, 1)
    outcome = await provider.provision_sandbox(
        identity=s1, run_spec=spec, shard_id=s1.shard_id or ""
    )
    assert outcome.state == "succeeded", outcome.error
    assert outcome.error is None
    assert broker.executions_started_total == 1
    await provider.aclose()


# ---------------------------------------------------------------------------
# F8: preserve 401/403 security_signal during query_by_identity and reconcile
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("status_code", [401, 403])
@pytest.mark.parametrize(
    "kind",
    [
        SideEffectKind.SANDBOX_CREATE,
        SideEffectKind.COMMAND_START,
        SideEffectKind.TEST_EXECUTE,
    ],
)
async def test_f8_query_by_identity_preserves_security_signal_not_unknown(
    status_code: int, kind: SideEffectKind
) -> None:
    spec = load_golden_spec()
    broker = R2StrictBroker(spec["instance_id"], spec=spec)
    provider = _provider(broker)
    s1 = _shard_identity(spec, 1, 1)
    broker.push_fault(
        "/execution/status",
        broker.error_response(
            status_code,
            "UNAUTHENTICATED" if status_code == 401 else "CROSS_ENGAGEMENT",
            "security_signal",
            "auth rejected",
        ),
    )
    outcome = await provider.query_by_identity(identity=s1, kind=kind)
    assert outcome.state == "failed", outcome
    assert outcome.error is not None
    assert outcome.error.error_class == ErrorClass.SECURITY_SIGNAL
    await provider.aclose()


async def test_f8_reconcile_401_on_reconcile_endpoint_preserved() -> None:
    spec = load_golden_spec()
    broker = R2StrictBroker(spec["instance_id"], spec=spec)
    provider = _provider(broker)
    s1 = _shard_identity(spec, 1, 1)
    prov = await provider.provision_sandbox(
        identity=s1, run_spec=spec, shard_id=s1.shard_id or ""
    )
    exec_id = str(prov.provider_handle)
    broker.executions[exec_id]["outcome"] = "unknown"
    broker.executions[exec_id]["state"] = "reconciling"
    broker.push_fault(
        "/execution/reconcile",
        broker.error_response(401, "UNAUTHENTICATED", "security_signal", "bad token"),
    )
    outcome = await provider.query_by_identity(
        identity=s1, kind=SideEffectKind.SANDBOX_CREATE, provider_handle=exec_id
    )
    assert outcome.state == "failed"
    assert outcome.error is not None
    assert outcome.error.error_class == ErrorClass.SECURITY_SIGNAL
    await provider.aclose()


# ---------------------------------------------------------------------------
# NB-3 / NB-1: unified resource handles, restart discovery, notifier seam
# ---------------------------------------------------------------------------


async def test_nb3_active_resources_and_owners_use_canonical_execution_handles() -> (
    None
):
    spec = load_golden_spec()
    spec["resources"]["max_concurrent_shards"] = 1
    broker = R2StrictBroker(spec["instance_id"], spec=spec)
    store = InMemoryOrchestrationStore()
    provider = _provider(broker, store=store)
    s1 = _shard_identity(spec, 1, 1)
    prov = await provider.provision_sandbox(
        identity=s1, run_spec=spec, shard_id=s1.shard_id or ""
    )
    exec_id = str(prov.provider_handle)
    broker.set_running(exec_id, 1)
    sbx_id = broker.executions[exec_id]["shards"][0]["attempts"][-1]["sandbox_id"]
    assert sbx_id and sbx_id.startswith("sbx-")

    from qaas.orchestration.models import ShardPhase, ShardState

    now = "2026-12-18T00:00:00Z"
    await store.upsert_shard(
        ShardState(
            shard_id=s1.shard_id or "",
            instance_id=spec["instance_id"],
            run_id=spec["run_id"],
            attempt=1,
            ordinal=1,
            total=1,
            idempotency_key=s1.idempotency_key,
            phase=ShardPhase.RUNNING,
            sandbox_vm_id=exec_id,
            command_handle=exec_id,
            updated_at=now,
        )
    )

    active = await provider.list_active_resources(instance_id=spec["instance_id"])
    assert active.sandbox_vm_ids == [exec_id]
    owners = await provider.list_resource_owners(instance_id=spec["instance_id"])
    assert owners[exec_id] == spec["run_id"]
    known_handles = (
        set(active.sandbox_vm_ids)
        | set(active.command_handles)
        | set(active.credential_ids)
    )
    assert set(owners).issubset(known_handles)

    # Fresh provider (cold in-memory caches, after worker restart) discovers via store.
    restarted = _provider(broker, store=store)
    active2 = await restarted.list_active_resources(instance_id=spec["instance_id"])
    assert active2.sandbox_vm_ids == [exec_id]

    # Explicit sbx_ handle still resolves to the owning execution, never 404-absent.
    destroyed = await restarted.destroy_sandbox(
        identity=s1, sandbox_vm_id=sbx_id, reason="orphan_sweep"
    )
    assert destroyed.state == "succeeded", destroyed.error
    assert destroyed.result.get("already_absent") is not True
    assert broker.executions[exec_id]["cancellation_requested"] is True
    await restarted.aclose()
    await provider.aclose()


async def test_nb1_load_broker_provider_wires_m1_audit_notifier(
    tmp_path: Path, base_run_spec: dict[str, Any]
) -> None:
    from .test_entrypoint_shims import _base_env

    env = _base_env(tmp_path, test_mode=True)
    broker = R2StrictBroker(base_run_spec["instance_id"])
    env["BROKER_BASE_URL"] = "http://broker.internal:8080"
    env["BROKER_SERVICE_TOKEN"] = broker.token
    settings = load_runtime_settings(env)
    store = InMemoryOrchestrationStore()

    provider = load_broker_provider(settings, env, store=store)
    assert isinstance(provider, HttpBrokerEffectProvider)
    identity = IdempotencyIdentity(
        instance_id=settings.instance_id,
        run_id=base_run_spec["run_id"],
        attempt=1,
        idempotency_key=f"{base_run_spec['idempotency_key']}:notify:PROPOSED",
        request_sha256=run_spec_sha256(base_run_spec),
    )
    outcome = await provider.notify(
        identity=identity, event="PROPOSED", summary="run proposed"
    )
    assert outcome.state == "succeeded", outcome.error
    assert outcome.result["delivered"] is False
    assert outcome.result["outbound_enabled"] is False
    audits = await store.list_audits(settings.instance_id, base_run_spec["run_id"])
    assert any(a.action == "run.notify" for a in audits)
    await provider.aclose()


def test_canonical_key_inputs_module_has_single_implementation() -> None:
    from qaas.orchestration.sharding import compute_suite_digest

    spec = RunSpec.model_validate(load_golden_spec())
    assert compute_suite_digest(spec, spec.execution_profile.sha256 or "") == (
        spec.source.suite_digest
    )
