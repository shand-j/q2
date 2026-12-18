"""Control-plane FastAPI entrypoint package for PRD-003 durable orchestration.

Kept free of import-time side effects so ``qaas.api.config`` can be shared by
the Temporal worker without importing ``qaas.api.main`` (which validates the
process environment and builds ``app`` at import time).
"""
