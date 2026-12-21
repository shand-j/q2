# Instance configuration templates

These JSON files are synthetic starting points for one real client engagement:

- `instance-consultancy-hosted.json` — consultancy-owned Railway workspace.
- `instance-client-hosted.json` — client-owned Railway workspace.

Copy the appropriate file into the git-ignored `.qaas/client/` directory and
replace every synthetic value before use. Follow
[`docs/consultant/launch.md`](../../docs/consultant/launch.md) for the required
fields, validation commands, and live-deployment status.

The templates contain placeholder image digests, hosts, identities, and resource
IDs. Schema-valid placeholder values are not deployable client values. Never add
real client data or plaintext credentials to these repository templates.
