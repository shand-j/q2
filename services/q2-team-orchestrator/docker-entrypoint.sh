#!/bin/bash
set -e

# Kimi and other CLI tooling must store config/sessions under the persistent
# volume, not the container's ephemeral home directory.
export HOME=/var/lib/q2

# tini runs as PID 1 and forwards signals to this child PID. Railway persistent
# volumes are mounted as root: when running as root, fix ownership of the data
# directory, then drop to the q2 user before starting Node. Both branches use
# exec so gosu/node keep this direct-child PID for tini signal forwarding and
# exit-code propagation while tini reaps adopted orphan grandchildren.
if [[ "$(id -u)" == "0" ]]; then
    chown -R q2:q2 /var/lib/q2
    exec gosu q2:q2 node dist/src/index.js "$@"
fi

exec node dist/src/index.js "$@"
