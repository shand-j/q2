"""Offline HTTP client and JSON Schema validator for the broker Adapter SPI v1."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import httpx
from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

CONTRACT_VERSION = "1.1.0"


class BrokerApiError(RuntimeError):
    """Classified error returned by the sandbox broker HTTP API."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int,
        code: str,
        classification: str,
        retryable: bool,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.classification = classification
        self.retryable = retryable


def build_schema_registry(contracts_dir: Path) -> Registry[Any]:
    """Build a Draft 2020-12 referencing registry for canonical QaaS schemas."""
    registry: Registry[Any] = Registry()
    for sub in ("v1", "adapter-spi/v1"):
        for path in sorted((contracts_dir / sub).glob("*.json")):
            doc = json.loads(path.read_text(encoding="utf-8"))
            if "$id" in doc and "$schema" in doc:
                resource = Resource.from_contents(doc, DRAFT202012)
                registry = registry.with_resource(doc["$id"], resource)
                registry = registry.with_resource(path.name, resource)
    return registry


class SpiSchemaValidator:
    """Validates Adapter SPI v1 requests and responses against canonical schemas."""

    def __init__(self, repo_root: Path) -> None:
        """Initialize validators from the repository's ``contracts/`` directory."""
        contracts_dir = repo_root / "contracts"
        self._registry = build_schema_registry(contracts_dir)
        spi_dir = contracts_dir / "adapter-spi" / "v1"
        self._execution = json.loads(
            (spi_dir / "execution-adapter.json").read_text(encoding="utf-8")
        )
        self._sandbox = json.loads(
            (spi_dir / "sandbox-adapter.json").read_text(encoding="utf-8")
        )
        self._common = json.loads((spi_dir / "common.json").read_text(encoding="utf-8"))

    def _validator(self, schema: dict[str, Any]) -> Draft202012Validator:
        return Draft202012Validator(schema, registry=self._registry)

    def validate_request(self, kind: str, op: str, payload: dict[str, Any]) -> None:
        """Validate an Adapter SPI v1 operation request."""
        doc_id = (
            f"https://factory.internal/schemas/qaas/adapter-spi/v1/{kind}-adapter.json"
        )
        schema = {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$ref": f"{doc_id}#/properties/{op}",
        }
        self._validator(schema).validate(payload)

    def validate_operation_result(self, payload: dict[str, Any]) -> None:
        """Validate an ``operationResult`` response."""
        schema = {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$ref": (
                "https://factory.internal/schemas/qaas/adapter-spi/v1/"
                "common.json#/$defs/operationResult"
            ),
        }
        self._validator(schema).validate(payload)

    def validate_health_result(self, payload: dict[str, Any]) -> None:
        """Validate a ``healthResult`` response."""
        schema = {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$ref": (
                "https://factory.internal/schemas/qaas/adapter-spi/v1/"
                "common.json#/$defs/healthResult"
            ),
        }
        self._validator(schema).validate(payload)


class ExecutionSpiClient:
    """Async client for the broker's REST and canonical ExecutionAdapter SPI v1."""

    def __init__(
        self,
        base_url: str,
        token: str,
        instance_id: str,
        repo_root: Path,
    ) -> None:
        """Initialize the client with a bearer token kept only in memory."""
        self._base_url = base_url.rstrip("/")
        self._instance_id = instance_id
        self._client = httpx.AsyncClient(
            base_url=self._base_url,
            headers={"Authorization": f"Bearer {token}"},
            timeout=10.0,
        )
        self.validator = SpiSchemaValidator(repo_root)
        self.broker_process: subprocess.Popen[bytes] | None = None

    async def __aenter__(self) -> ExecutionSpiClient:
        """Enter async context."""
        return self

    async def __aexit__(self, *_exc: object) -> None:
        """Close the HTTP connection pool."""
        await self.aclose()

    async def aclose(self) -> None:
        """Close the underlying httpx client."""
        await self._client.aclose()

    @property
    def instance_id(self) -> str:
        """Return the engagement instance ID bound to this client."""
        return self._instance_id

    @staticmethod
    def identity_for(
        run_spec: dict[str, Any],
        *,
        attempt: int = 1,
        request_sha256: str | None = None,
        shard_id: str | None = None,
    ) -> dict[str, Any]:
        """Build a canonical ``IdempotencyIdentity`` for a RunSpec."""
        identity: dict[str, Any] = {
            "instance_id": run_spec["instance_id"],
            "run_id": run_spec["run_id"],
            "attempt": attempt,
            "idempotency_key": run_spec["idempotency_key"],
        }
        if request_sha256 is not None:
            identity["request_sha256"] = request_sha256
        if shard_id is not None:
            identity["shard_id"] = shard_id
        return identity

    async def health(self) -> dict[str, Any]:
        """Fetch and schema-validate ``HealthResult``."""
        payload = await self._request(
            "GET", "/health", params={"contract_version": CONTRACT_VERSION}
        )
        self.validator.validate_health_result(payload)
        return payload

    async def compile(
        self,
        run_spec: dict[str, Any],
        *,
        shards: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Dry-run compile a RunSpec without creating any sandbox."""
        body: dict[str, Any] = {"run_spec": run_spec}
        if shards is not None:
            body["shards"] = shards
        return await self._request("POST", "/v1/compile", json_body=body)

    async def start(
        self,
        run_spec: dict[str, Any],
        shard_keys: list[str],
        *,
        attempt: int = 1,
        request_sha256: str | None = None,
        previous_execution_id: str | None = None,
        extra_payload: dict[str, Any] | None = None,
        raw_request: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Start a policy-checked RunSpec via ``/execution/start``."""
        payload: dict[str, Any] = {
            "run_spec": run_spec,
            "shard_keys": shard_keys,
        }
        if previous_execution_id is not None:
            payload["previous_execution_id"] = previous_execution_id
        if extra_payload:
            payload.update(extra_payload)
        request = raw_request or {
            "contract_version": CONTRACT_VERSION,
            "identity": self.identity_for(
                run_spec, attempt=attempt, request_sha256=request_sha256
            ),
            "deadline": {"timeout_seconds": 120},
            "payload": payload,
        }
        self.validator.validate_request("execution", "start", request)
        result = await self._request("POST", "/execution/start", json_body=request)
        self.validator.validate_operation_result(result)
        return result

    async def status(
        self, identity: dict[str, Any], *, provider_handle: str | None = None
    ) -> dict[str, Any]:
        """Query ``/execution/status`` by original identity."""
        body: dict[str, Any] = {
            "contract_version": CONTRACT_VERSION,
            "identity": identity,
        }
        if provider_handle is not None:
            body["provider_handle"] = provider_handle
        self.validator.validate_request("execution", "status", body)
        result = await self._request("POST", "/execution/status", json_body=body)
        self.validator.validate_operation_result(result)
        return result

    async def shards(self, identity: dict[str, Any]) -> list[dict[str, Any]]:
        """List deterministic shards and attempt lineage for an execution."""
        body = {"contract_version": CONTRACT_VERSION, "identity": identity}
        result = await self._request("POST", "/execution/shards", json_body=body)
        return result["shards"]

    async def logs(
        self,
        identity: dict[str, Any],
        *,
        limit: int = 500,
        after_sequence: int | None = None,
        shard_key: str | None = None,
    ) -> list[dict[str, Any]]:
        """Fetch bounded log chunks for an execution."""
        params: dict[str, str | int] = {"limit": limit}
        if after_sequence is not None:
            params["after_sequence"] = after_sequence
        if shard_key is not None:
            params["shard_key"] = shard_key
        body = {"contract_version": CONTRACT_VERSION, "identity": identity}
        result = await self._request(
            "POST", "/execution/logs", json_body=body, params=params
        )
        return result["logs"]

    async def cancel(
        self,
        identity: dict[str, Any],
        *,
        reason: str,
        term_grace_seconds: int = 1,
    ) -> dict[str, Any]:
        """Cancel an execution via TERM/KILL escalation."""
        body = {
            "contract_version": CONTRACT_VERSION,
            "identity": identity,
            "reason": reason,
            "term_grace_seconds": term_grace_seconds,
        }
        self.validator.validate_request("execution", "cancel", body)
        result = await self._request("POST", "/execution/cancel", json_body=body)
        self.validator.validate_operation_result(result)
        return result

    async def reconcile(
        self,
        identity: dict[str, Any],
        *,
        provider_handle: str | None = None,
        reason: str = "unknown_outcome_reconcile",
    ) -> dict[str, Any]:
        """Reconcile an unknown-outcome execution by original identity."""
        body: dict[str, Any] = {
            "contract_version": CONTRACT_VERSION,
            "identity": identity,
            "reason": reason,
        }
        if provider_handle is not None:
            body["provider_handle"] = provider_handle
        self.validator.validate_request("execution", "reconcile", body)
        result = await self._request("POST", "/execution/reconcile", json_body=body)
        self.validator.validate_operation_result(result)
        return result

    async def rest_get(self, path: str) -> dict[str, Any]:
        """Perform an authenticated GET against a broker REST endpoint."""
        return await self._request("GET", path)

    async def rest_post(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        """Perform an authenticated POST against a broker REST endpoint."""
        return await self._request("POST", path, json_body=body)

    async def _request(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        params: dict[str, str | int] | None = None,
    ) -> dict[str, Any]:
        response = await self._client.request(
            method, path, json=json_body, params=params
        )
        if response.status_code >= 400:
            code = f"HTTP_{response.status_code}"
            classification = "unknown"
            retryable = response.status_code >= 500
            message = f"Broker returned HTTP {response.status_code}"
            try:
                err = response.json().get("error", {})
                code = err.get("code", code)
                classification = err.get("classification", classification)
                retryable = bool(err.get("retryable", retryable))
                message = err.get("message", message)
            except (ValueError, AttributeError):
                pass
            raise BrokerApiError(
                message,
                status_code=response.status_code,
                code=code,
                classification=classification,
                retryable=retryable,
            )
        return response.json()
