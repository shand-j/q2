#!/bin/bash
set -e

# Railway persistent volumes are mounted as root. When running as root, fix
# ownership of the data directory so the runtime user can persist state and
# OAuth credentials, then drop to the q2 user before starting Node.
if [[ "$(id -u)" == "0" ]]; then
    chown -R q2:q2 /var/lib/q2
    exec gosu q2:q2 node dist/src/index.js "$@"
fi

exec node dist/src/index.js "$@"
