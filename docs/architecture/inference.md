# Inference adapter architecture

PRD-008 defines a thin, replaceable per-instance inference adapter. The goal is to enforce instance-approved chat and embedding routes, data classes, budgets, lineage, residency, structured-output validation, and fail-closed behavior without introducing a mandatory gateway or silent fallback.

## Design principles

- **Profile-owned routes.** Every model endpoint, credential reference, residency constraint, data-class list, rate card, and budget is declared in the instance `InferenceProfile`. Callers supply only task identity and payload; they cannot override the route.
- **Fail closed.** If the profile is disabled, a kill switch is active, the route is missing, credentials fail, residency or data-class checks fail, output schema validation fails, or a budget ceiling would be exceeded, the adapter returns a deterministic safe classification and never falls back to another provider.
- **Atomic budgets.** Each call reserves estimated tokens/cost/time against task, run, instance-day, and campaign ceilings before calling the provider, then reconciles actual usage afterward. Partial multi-scope reservations are rolled back automatically.
- **No raw prompt telemetry.** Call records contain route, context digest, budget decision, latency, token/cost usage, retry count, and finish class, but never the prompt text or raw response body.
- **Replaceable transport.** The adapter is transport-agnostic. A deterministic `FakeTransport` is used for tests and qualification. A `LiteLLMCompatibleTransport` provides the same adapter semantics using LiteLLM-shaped HTTP requests without adding a `litellm` dependency.

## Package layout

```
src/qaas/inference/
├── __init__.py          # public exports
├── adapter.py           # InferenceAdapter: policy, retries, budget, lineage
├── budget.py            # BudgetStore and atomic InMemoryBudgetStore
├── db.py                # SqlAlchemyBudgetStore, engine helpers, ORM model
├── errors.py            # typed inference errors with finish classes
├── models.py            # Pydantic v2 models for profiles, requests, results
├── qualification.py     # candidate/activation/rollback lifecycle
├── telemetry.py         # InMemoryTelemetrySink and call records
└── transports.py        # Transport, FakeTransport, LiteLLMCompatibleTransport
```

## Adapter operations

- `complete_structured(request: StructuredOutputRequest) -> StructuredOutputResult`
- `embed(request: EmbeddingRequest) -> EmbeddingResult`
- `health() -> list[HealthStatus]`
- `usage(task_id: str, run_id: str) -> dict`

`revoke(task_id)` was removed; secret lifecycle is handled by the instance credential resolver outside the adapter.

Each operation:

1. Rejects caller-supplied `caller_endpoint`, `caller_model`, or `caller_credential_ref`.
2. Resolves the route from the active `InferenceProfile` based on `RouteKind` and takes a stable snapshot of the profile for the remainder of the call.
3. Checks instance and task-type kill switches.
4. Validates the payload data class against the intersection of the profile and route allowlists.
5. Enforces that the route `residency` matches the instance policy.
6. Reserves budget across all scopes atomically.
7. Executes the transport with policy-limited retries and bounded exponential backoff.
8. For structured outputs, validates the returned content against `output_schema` using `jsonschema`.
9. Classifies the outcome (success, timeout, throttle, malformed, content rejection, provider failure, killed, budget exceeded, security denial).
10. Reconciles actual usage and releases the reservation; unexpected exceptions still reconcile and emit lineage.
11. Emits a lineage record without raw prompt content; the record's `resolved_endpoint` has userinfo, query, and fragment stripped.
12. Returns a bounded result or raises a deterministic `InferenceError`.

## Budget model

Budgets are scoped:

- `task` – per task_id
- `run` – per run_id
- `instance_day` – per instance per calendar day
- `campaign` – per instance campaign

Each scope tracks `max_tokens`, `max_cost_usd`, and `max_time_seconds`. The adapter reserves estimated amounts before the call and commits actual amounts after. Profile-level ceilings can be further restricted by per-route ceilings.

`InMemoryBudgetStore` is used for unit tests and single-process adapters. `SqlAlchemyBudgetStore` persists budgets to PostgreSQL (native `inference` schema) or SQLite (attached `inference` sidecar) using row-level locking for multi-process workers. A managed Alembic migration for the `inference` schema is not yet included; the store is tested by creating its table ad-hoc in SQLite and would need a `0006_inference` migration before use in production PostgreSQL.

## Route qualification

`ProfileActivation` manages active and candidate profiles:

1. `propose_candidate(profile)` stages a new route/model.
2. `mark_qualification_passed(ref)` records that the engagement qualification suite passed.
3. `activate_candidate()` promotes the candidate only after qualification.
4. `rollback()` immediately restores the previous active profile and discards the candidate.

## Integration seams

- The adapter accepts an optional `CredentialResolver` to check whether route credentials are resolvable; the actual secret resolver that turns `credential_ref` into an Authorization header lives outside this package.
- A PostgreSQL- or SQLite-backed `SqlAlchemyBudgetStore` can replace `InMemoryBudgetStore` for multi-process workers.
- A real OpenTelemetry sink can replace `InMemoryTelemetrySink`.
- Outer retries, idempotency, and side-effect ownership remain with Temporal per PRD-003; this adapter performs only transport-level retries.
