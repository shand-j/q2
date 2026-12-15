---
name: stage-quality
stages:
- unit-tests
passingScore: 0.8
samplingRate: 0
labels:
- value: pass
  score: 1.0
- value: fail
  score: 0.0
x-qaas:
  llmJudgeEnabled: false
  grantsAcceptance: false
  authorizesExternalEffects: false
  advisoryOnly: true
---
Advisory stage rubric.
