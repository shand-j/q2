# Production Runner Profiles (`BROKER_PROFILE_DIR`)

This directory is intentionally free of `.json` profile files in source control.
In the container image, `BROKER_PROFILE_DIR` defaults to `/data/profiles` on the
dedicated `broker-state` volume rather than this source directory.

At container start, `docker-entrypoint.sh` runs `scripts/ensure-runtime-assets.mjs`
(as root only when the container starts as root, before dropping to uid/gid 1000
via `setpriv`) to:

1. Create or verify the instance-local HMAC-SHA256 keyring at
   `BROKER_SIGNING_KEYS_PATH` (default `/data/keyring.json`, mode `0400`, parent
   directory `0700`). Synthetic/test-only keys are never generated or accepted.
2. Sign the non-secret unsigned base templates in `profiles/templates/`
   (`unit-python`, `playwright`, `k6`) with broker's own `signRunnerProfile` /
   digest implementation into `BROKER_PROFILE_DIR` as `<profile_id>.json`
   (mode `0600`, directory `0700`), idempotently across restarts.

Operators may instead pre-sign production profiles offline with their own KMS/HSM
or external HMAC keyring and mount `BROKER_SIGNING_KEYS_PATH` and
`BROKER_PROFILE_DIR` at those provisioned paths. In that case place pre-signed
`.json` profiles in a dedicated directory and point `BROKER_PROFILE_DIR` at it.

Synthetic test-only profiles and keyrings live under `services/sandbox-broker/test/fixtures/`
and are excluded from the runtime container image.
