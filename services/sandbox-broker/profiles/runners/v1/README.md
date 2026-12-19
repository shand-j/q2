# Production Runner Profiles (`BROKER_PROFILE_DIR`)

This directory is intentionally empty in source control. Production runner
profiles are signed offline with a production HMAC-SHA256 keyring (never
committed) and provisioned onto the broker's instance-local volume or secret
mount at deploy time. Set `BROKER_PROFILE_DIR` and `BROKER_SIGNING_KEYS_PATH`
to those provisioned paths.

Synthetic test-only profiles and keyrings live under `services/sandbox-broker/test/fixtures/`
and are excluded from the runtime container image.
