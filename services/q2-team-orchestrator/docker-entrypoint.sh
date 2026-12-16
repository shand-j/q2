#!/bin/bash
set -e

# The Railway-supplied persistent volume is mounted at /var/lib/q2 and is
# root-owned when first attached. Fix ownership so the runtime user can write
# state and OAuth credentials, then drop privileges before running Node.
chown -R q2:q2 /var/lib/q2

exec setpriv --reuid=q2 --regid=q2 --clear-groups -- node dist/src/index.js "$@"
