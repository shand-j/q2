"""Allow ``python -m qaas.deployment.migrations`` in Railway preDeploy."""

from qaas.deployment.migrations import main

if __name__ == "__main__":
    raise SystemExit(main())
