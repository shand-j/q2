# Use and export QE playbooks

Q2 ships seven versioned, portable QE playbooks. Playbooks bind QE activities to
event mappings, knowledge references, runner/authoring profiles, reviewers,
budgets, and output templates.

## Built-in playbooks

| ID | Kind | Purpose |
|---|---|---|
| `discovery` | Discovery | Understand the codebase, risks, and existing test coverage. |
| `planning` | Planning | Plan refinement, sprint scope, and test strategy. |
| `sprint` | Sprint | Execute the current sprint's deterministic and exploratory tests. |
| `exploratory` | Exploratory | Bounded exploration with charters, forbidden actions, and oracles. |
| `regression` | Regression | Plan, execute, and automate regression suites. |
| `triage` | Triage | Assess release risk, defects, and flaky candidates. |
| `coaching` | Coaching | Build client QE capability and repeatable practices. |

## List playbooks

```bash
uv run qaas-consultant status \
  --instance synthetic-eng-alpha \
  --consultant consultant-alice \
  --token "$QAAS_CONSULTANT_TOKEN" \
  --view playbooks
```

## Select and configure a playbook

Playbooks are configured through `LaunchState.playbooks`. The CLI stores
selected playbooks and their engagement-specific bindings.

Example playbook payload (used by engagement automation, not directly a CLI
subcommand):

```json
{
  "playbook_id": "sprint-alpha-12",
  "version": "1.0.0",
  "kind": "sprint",
  "title": "Alpha sprint 12",
  "selected": true,
  "event_mappings": {
    "pull_request:opened": "sprint-alpha-12"
  },
  "knowledge_refs": ["knowledge://synthetic-eng-alpha/journeys/login"],
  "profile_refs": ["alpha-sprint"],
  "reviewer_identities": ["reviewer-bob", "client-lead-carol"],
  "budget_usd": 500.0,
  "evidence_templates": ["junit", "screenshot"],
  "output_templates": {
    "report": "sprint-report.md"
  }
}
```

## Export selected playbooks

Export only the playbooks you explicitly select. The export directory is
confinement-checked: `..` traversal and symlinks are rejected.

```bash
uv run qaas-consultant export \
  --instance synthetic-eng-alpha \
  --consultant consultant-alice \
  --token "$QAAS_CONSULTANT_TOKEN" \
  --playbook discovery \
  --playbook sprint-alpha-12 \
  --playbook coaching \
  --out .qaas/consultant/playbook-export
```

Expected output:

```json
{
  "instance_id": "synthetic-eng-alpha",
  "out_dir": ".qaas/consultant/playbook-export",
  "playbooks": ["discovery", "sprint-alpha-12", "coaching"]
}
```

Exported playbooks are engagement-specific and portable; no central client
workspace service is required.

## Playbook checklist

- [ ] Only playbooks needed for the engagement are selected.
- [ ] Each selected playbook has a `profile_refs` entry that resolves.
- [ ] Reviewer identities and budgets are configured.
- [ ] Event mappings do not trigger unintended work.
- [ ] Export output is stored in an approved, confined directory.

## Common playbook issues

| Symptom | Cause | Recovery |
|---|---|---|
| `--playbook is required` | No playbook IDs passed to `export`. | Pass one or more IDs explicitly. |
| `playbook id not found` | The ID is not in the built-in library or the launch state. | Check IDs with `--view playbooks`. |
| `path escapes confinement` | `--out` contains `..` or resolves outside the workspace. | Use a path under the engagement working directory. |

## Next steps

- [Hand over or close the engagement](handover-teardown.md).
