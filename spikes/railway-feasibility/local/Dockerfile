FROM python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34 AS seccomp-builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends gcc libc6-dev \
    && rm -rf /var/lib/apt/lists/*

COPY runner/seccomp-exec.c /src/seccomp-exec.c
RUN gcc -O2 -Wall -Wextra -static -o /seccomp-exec /src/seccomp-exec.c

FROM python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        nftables \
        libcap2-bin \
        iproute2 \
        curl \
        dnsutils \
        procps \
        iptables \
    && rm -rf /var/lib/apt/lists/*

COPY runner/bootstrap-runner.sh /opt/qaas/bootstrap-runner.sh
COPY runner/run-bounded.sh /opt/qaas/run-bounded.sh
COPY --from=seccomp-builder /seccomp-exec /opt/qaas/seccomp-exec
RUN chmod 0755 /opt/qaas/bootstrap-runner.sh /opt/qaas/run-bounded.sh /opt/qaas/seccomp-exec
