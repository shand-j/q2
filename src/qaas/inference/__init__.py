"""PRD-008 per-instance inference adapter and budget enforcement."""

from __future__ import annotations

from qaas.inference.adapter import (
    CredentialResolver,
    InferenceAdapter,
)
from qaas.inference.budget import BudgetSnapshot, BudgetStore, InMemoryBudgetStore
from qaas.inference.db import (
    SqlAlchemyBudgetStore,
    build_inference_async_engine,
    build_inference_session_factory,
)
from qaas.inference.errors import InferenceError
from qaas.inference.models import (
    BudgetCeilings,
    BudgetScope,
    EmbeddingRequest,
    EmbeddingResult,
    FinishClass,
    InferenceProfile,
    KillSwitchConfig,
    ModelRoute,
    RateCard,
    RouteKind,
    StructuredOutputRequest,
    StructuredOutputResult,
    sanitize_endpoint,
)
from qaas.inference.qualification import ProfileActivation
from qaas.inference.telemetry import InferenceCallRecord, InMemoryTelemetrySink
from qaas.inference.transports import (
    FakeTransport,
    LiteLLMCompatibleTransport,
    Transport,
)

__all__ = [
    "BudgetCeilings",
    "BudgetScope",
    "BudgetSnapshot",
    "BudgetStore",
    "CredentialResolver",
    "EmbeddingRequest",
    "EmbeddingResult",
    "FakeTransport",
    "FinishClass",
    "InMemoryBudgetStore",
    "InMemoryTelemetrySink",
    "InferenceAdapter",
    "InferenceCallRecord",
    "InferenceError",
    "InferenceProfile",
    "KillSwitchConfig",
    "LiteLLMCompatibleTransport",
    "ModelRoute",
    "ProfileActivation",
    "RateCard",
    "RouteKind",
    "SqlAlchemyBudgetStore",
    "StructuredOutputRequest",
    "StructuredOutputResult",
    "Transport",
    "build_inference_async_engine",
    "build_inference_session_factory",
    "sanitize_endpoint",
]
