---
description: Executes signed deterministic QE runner profiles in fresh Railway Sandbox VMs.
workerRole: custom
runner: railway-sandbox
secrets:
  - SYNTHETIC_CLIENT_GITHUB_TOKEN
  - SYNTHETIC_CLIENT_ARTIFACT_KEY
requiredRepos:
  - owner: synthetic-client-org
    name: client-portal
    codeForge: github
networkPolicy: {}
x-qaas:
  engagementRef: syn-eng-client-01
  executionMode: deterministic_sandbox
  sideEffectOwner: temporal
  outerRetryOwner: temporal
  directSideEffectsAllowed: false
  canGrantAcceptance: false
  runnerProfileRef: qaas://runner-profiles/railway-sandbox-qe@v1.0.0
  egressPolicyRef: qaas://egress-policies/default-deny-qe@v1.0.0
  evidenceProfileRef: qaas://evidence-profiles/complete-bundle@v1.0.0
---
Execute only policy-checked RunSpecs referencing signed, versioned runner
profiles inside fresh, non-root Railway Sandbox VMs owned by this client
engagement. Pin source and test revisions, lockfiles, locale, timezone, and
seeds. Collect machine-readable results, bounded logs, and SHA-256 artifact
digests, then hand evidence to Temporal. Never retry outer side effects, access
cloud metadata or provider control APIs, deploy to production, access another
engagement's repositories or state, or accept your own work.
