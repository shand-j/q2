# Proposal-Only Agent Factory (PRD-009)

This document describes the PRD-009 implementation in `src/qaas/proposals`.

## Goals

Generate, repair, reproduce, and explore verification assets as bounded,
reviewable proposals using mixed deterministic and agentic workers, without
autonomous merging, deployment, or production access.

- Consultant-approved task selection and ranking.
- Rejection of unconstrained, unsafe, poor-context, no-oracle, or
  no-review-capacity work.
- Deterministic `analyze → scaffold → generate → execute → diagnose → repair →
  minimize` state transitions.
- Convention-aware deterministic parsers and templates for synthetic Python and
  Java repositories.
- Failure classification that never weakens assertions and does not spend model
  repairs on environment outages.
- Repeated-signature and model/repair/time/action/candidate/diff/execution
  budgets with complete attempt evidence.
- Typed, allowlisted tools authorized outside prompts.
- Task-local/test-only write confinement and denial of production edits, added
  tools, provider/Railway APIs, direct publication, and credential access.
- Reviewable `Proposal` output with patch/findings, commands, environment
  provenance, evidence links, rationale, limitations, and questions.
- Bounded exploratory charters with safe target, journey, account class,
  forbidden actions, known oracles, and chronological evidence.
- Deterministic/agent/mixed/multi-agent portfolio evaluation that retains only
  qualified unique value and never treats voting as independent acceptance.

## Package layout

```
src/qaas/proposals/
├── __init__.py          # public exports
├── models.py            # Pydantic v2 domain models
├── adapters.py          # optional OpenHands/LangGraph/generator boundaries
├── agents.py            # ProposalAgentFactory and portfolio evaluation
├── budgets.py           # budget guard, repeated signatures, failure routing
├── exploration.py       # bounded exploratory charters
├── failure.py           # failure classification
├── parsers.py           # convention-aware scaffolds for Python/Java
├── ports.py             # inference, execution, and evidence integration ports
├── selection.py         # consultant-approved task selection and ranking
├── state_machine.py     # deterministic authoring pipeline transitions
└── tools.py             # typed allowlisted tool registry and executor
```

## Integration seams

- **Inference:** `InferencePort` / `InferenceAdapterPort` wrap the PRD-008
  `InferenceAdapter` so model calls are policy-checked, budgeted, and fail-closed.
  Disabling `agent_authoring` bypasses model calls and returns a deterministic
  synthetic body.
- **Execution:** `ExecutionPort` / `InMemoryExecutionPort` represent sandboxed
  test runs through PRD-004/Temporal; real calls go through a fresh Railway
  Sandbox VM.
- **Evidence:** `EvidencePort` / `InMemoryEvidencePort` link proposals to
  retained evidence through PRD-005.
- **Agent frameworks:** `AgentAdapter` and `DeterministicGeneratorAdapter` are
  optional boundaries. Only synthetic fakes (`FakeOpenHandsAdapter`,
  `FakeLangGraphAdapter`, `FakeDeterministicGenerator`) are registered by
  default; no LangGraph/OpenHands runtime is required.

## Task selection

`TaskSelector` ranks tasks by user value, oracle availability, context
completeness, isolation cost, review burden, and risk. It rejects:

- unconstrained repository-wide scope,
- production or Railway/provider-facing targets,
- tasks without an oracle (except bounded exploratory charters),
- tasks below context/value thresholds,
- work when reviewer capacity is unavailable.

## Authoring state machine

`AuthoringStateMachine` implements the seven deterministic stages:

1. **analyze** – load and validate context.
2. **scaffold** – produce a convention-aware test file scaffold.
3. **generate** – merge a model or synthetic body into the scaffold and validate
   the patch structurally.
4. **execute** – run tests and capture output.
5. **diagnose** – classify failures as product/test code/environment/missing
   context/unknown.
6. **repair** – adjust test code or reproduce product behavior without weakening
   assertions.
7. **minimize** – reduce diff size.

Failures route to permitted actions only. Environment outages and missing
context halt immediately. Product/test-code failures attempt repair until the
repair budget or repeated-signature threshold is reached.

## Tools and confinement

`ToolRegistry` authorizes concrete tool calls outside the prompt. Tools are
allowlisted by `ToolKind`, registered with schemas, and denied when they:

- target paths outside task-local test directories,
- touch credential/config locations (`.env`, `.ssh`, `.aws`, etc.),
- invoke forbidden executables (`railway`, `kubectl`, `aws`, `git`, `curl`, etc.),
- contact cloud metadata or provider control hosts,
- use unregistered or disabled tool kinds.

## Exploratory charters

`ExploratoryWorker` runs a bounded charter: safe target, journey, account class,
forbidden actions, known oracles, and action/time budgets. It records
chronological steps, marks observations unconfirmed, and returns a minimal
candidate reproduction where possible.

## Portfolio evaluation

`ProposalAgentFactory.evaluate_portfolio` compares deterministic, agent, mixed,
and multi-agent configurations on the same task and budget. A configuration is
retained only if it adds unique qualified value. Agent voting is never counted
as independent acceptance.

## Reproducibility

Every proposal carries `environment_provenance` with profile version, mode, and
tool versions, and links to retained evidence. Proposals are always emitted as
`draft` status and require independent review before promotion.

## Remaining live/private-evaluation gaps

- The current implementation uses synthetic fixtures and fake adapters. Real
  OpenHands/LangGraph integration, specialist generators (Keploy, Schemathesis,
  RESTler, EvoSuite, Pynguin, Hercules), and private qualification suites are
  adapter boundaries left for future work.
- The authoring pipeline currently uses a single hard-coded test command for
  execution; a real integration would compile the command from the task context
  and run it inside the Railway Sandbox broker.
- Proposal publication through PRD-010 acceptance gates is not implemented here.
