---
name: acceptance
workers:
- qe-runner
passingScore: 0.5
samplingRate: 0
labels:
- value: pass
  score: 1.0
- value: fail
  score: 0.0
x-qaas:
  llmJudgeEnabled: false
  grantsAcceptance: true
  authorizesExternalEffects: false
  advisoryOnly: true
---
Rubric attempting to self-approve.
