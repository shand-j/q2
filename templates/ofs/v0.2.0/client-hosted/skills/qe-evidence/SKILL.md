---
name: qe-evidence
description: Assemble and verify deterministic QE evidence bundles with SHA-256 digests and sandbox provenance.
---
# QE Evidence Bundle Skill

Use this skill to package deterministic QE outputs into a portable
EvidenceBundle inside the client engagement's own storage boundary:

1. Record the RunSpec digest, runner profile reference, image digest, sandbox
   VM identity, region, resource shape, and network isolation mode.
2. Stream bounded logs and store large outputs as files rather than relying on
   session scrollback.
3. Compute SHA-256 digests for every artifact and finalize uploads
   idempotently using destination-scoped upload URLs scoped to the client
   engagement's bucket.
4. Quarantine active or disguised content and redact or reject any credential
   material before finalization.
5. Compute completeness across all required shards and artifacts; never treat
   missing results as a pass.
