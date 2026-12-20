"""PRD-012: Observability, Reliability, Security Operations, and Economics.

Instance-local operations plane providing:
- cross-signal identity correlation and NFR-012-01 gap tracking;
- scrubbed, outage-resilient telemetry with independent evidence access;
- operational monitoring and actionable, runbook-linked alerting;
- least-privilege, immutable-audited incident runbooks;
- isolated capacity pools and fail-closed warm-pool reset verification;
- per-instance cost attribution and segmented, reconciled QE scorecards.
"""

from .alerts import DEFAULT_ALERT_RULES, AlertRule, OperationalAlerter, QeOutcome
from .capacity import (
    CapacityManager,
    CapacityPoolConfig,
    CapacityRequest,
    WarmPoolManager,
)
from .correlation import (
    CorrelationContext,
    IdentityChain,
    ModelRoute,
    ModelRouteMode,
    TelemetryGapRecord,
)
from .economics import CostReport, CostTolerance, EconomicsEngine
from .errors import (
    AlertPolicyError,
    CapacityExceededError,
    CrossInstanceOpsError,
    OpsError,
    ReconciliationError,
    RunbookApprovalError,
    RunbookAuthorizationError,
    RunbookVerificationError,
    TelemetryPolicyError,
    TelemetryUnavailableError,
    WarmPoolUnsafeError,
)
from .monitoring import MonitoringThresholds, OperationalMonitor, OperationalSnapshot
from .records import (
    ActionableCondition,
    AlertSeverity,
    AlertStatus,
    AttributionLabel,
    BaselineRecord,
    CapacityClass,
    ClientAssumption,
    CostCategory,
    CostRecord,
    CostSource,
    InstanceControls,
    InvoiceRecord,
    OperationalAlert,
    OpsRole,
    OutcomeClaim,
    QeWorkItem,
    QeWorkItemKind,
    RatioMetric,
    RunbookAction,
    RunbookDefinition,
    RunbookExecution,
)
from .runbooks import (
    InstanceOpsController,
    RunbookExecutor,
    RunbookRegistry,
    builtin_runbooks,
)
from .scorecards import (
    ScorecardEngine,
    ScorecardReport,
    SegmentDimension,
    SegmentScorecard,
)
from .store import (
    InMemoryOpsStore,
    OpsProjectionReader,
    OpsStore,
    ProjectionSnapshot,
    SqlAlchemyOpsStore,
)
from .telemetry import (
    IndependentEvidenceReader,
    InMemoryTelemetryBackend,
    OpsTelemetry,
    TelemetrySanitizer,
)

__all__ = [
    "DEFAULT_ALERT_RULES",
    "ActionableCondition",
    "AlertPolicyError",
    "AlertRule",
    "AlertSeverity",
    "AlertStatus",
    "AttributionLabel",
    "BaselineRecord",
    "CapacityClass",
    "CapacityExceededError",
    "CapacityManager",
    "CapacityPoolConfig",
    "CapacityRequest",
    "ClientAssumption",
    "CorrelationContext",
    "CostCategory",
    "CostRecord",
    "CostReport",
    "CostSource",
    "CostTolerance",
    "CrossInstanceOpsError",
    "EconomicsEngine",
    "IdentityChain",
    "InMemoryOpsStore",
    "InMemoryTelemetryBackend",
    "IndependentEvidenceReader",
    "InstanceControls",
    "InstanceOpsController",
    "InvoiceRecord",
    "ModelRoute",
    "ModelRouteMode",
    "MonitoringThresholds",
    "OperationalAlert",
    "OperationalAlerter",
    "OperationalMonitor",
    "OperationalSnapshot",
    "OpsError",
    "OpsProjectionReader",
    "OpsRole",
    "OpsStore",
    "OpsTelemetry",
    "OutcomeClaim",
    "ProjectionSnapshot",
    "QeOutcome",
    "QeWorkItem",
    "QeWorkItemKind",
    "RatioMetric",
    "ReconciliationError",
    "RunbookAction",
    "RunbookApprovalError",
    "RunbookAuthorizationError",
    "RunbookDefinition",
    "RunbookExecution",
    "RunbookExecutor",
    "RunbookRegistry",
    "RunbookVerificationError",
    "ScorecardEngine",
    "ScorecardReport",
    "SegmentDimension",
    "SegmentScorecard",
    "SqlAlchemyOpsStore",
    "TelemetryGapRecord",
    "TelemetryPolicyError",
    "TelemetrySanitizer",
    "TelemetryUnavailableError",
    "WarmPoolManager",
    "WarmPoolUnsafeError",
    "builtin_runbooks",
]
