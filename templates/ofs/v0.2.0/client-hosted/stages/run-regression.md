# Deterministic QE Regression Stage (Client-Hosted)

1. Resolve the signed RunSpec and verify its runner profile, egress policy, and
   pinned client repository commit SHA against factory policy.
2. Ask Temporal to create one fresh Railway Sandbox VM per shard in the client
   engagement's Railway project using the digest-pinned Linux runner image.
3. Execute the pinned unit, integration, and Playwright shard commands without
   outer retries or credential checkpointing.
4. Collect machine-readable results and artifact manifests with SHA-256
   digests, classify each shard outcome, and destroy every sandbox VM after
   evidence handoff to the client engagement's instance-local bucket.
5. Return shard outcomes and manifest digests to the foreman for routing to
   `review-evidence`.
