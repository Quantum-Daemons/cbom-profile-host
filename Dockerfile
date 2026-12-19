# syntax=docker/dockerfile:1
#
# Build from a checkout with the submodule:
#   docker build --build-arg PKIC_CBOM_COMMIT="$(git rev-parse HEAD:submodules/pkic-cbom)" \
#     -t cbom-profile-host .
# The build fetches nothing beyond the base image: no package manager, no pip.

# python:3.13-slim (Debian 13), pinned by the digest of its multi-platform index.
FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

# The pkic/cbom commit of the copied tools, shown on the page.
ARG PKIC_CBOM_COMMIT
RUN echo "$PKIC_CBOM_COMMIT" | grep -Eqx '[0-9a-f]{40}' \
    || { echo 'set --build-arg PKIC_CBOM_COMMIT="$(git rev-parse HEAD:submodules/pkic-cbom)"' >&2; exit 1; }

RUN useradd --system --uid 10001 --user-group --no-create-home --home-dir /nonexistent \
        --shell /usr/sbin/nologin cbom \
    && mkdir /data && chown 10001:10001 /data && chmod 700 /data \
    && mkdir /webhook-secret && chown 10001:10001 /webhook-secret && chmod 700 /webhook-secret \
    && echo /app > "$(python3 -c 'import sysconfig; print(sysconfig.get_path("purelib"))')/cbom-profile-host.pth"

COPY LICENSE NOTICE README.md /app/
COPY host/ /app/host/
COPY submodules/pkic-cbom/LICENSE /app/pkic-cbom/LICENSE
COPY submodules/pkic-cbom/docs/methodology/*.py submodules/pkic-cbom/docs/methodology/*.json \
     /app/pkic-cbom/docs/methodology/
COPY submodules/pkic-cbom/docs/methodology/policies/ /app/pkic-cbom/docs/methodology/policies/
# The CycloneDX 2.0 schema that pkic/cbom pins (Apache-2.0, with its LICENSE),
# where scanner_to_profile.py reads it: ../../tests/schemas from its directory.
COPY submodules/pkic-cbom/tests/schemas/cyclonedx-2.0/ /app/pkic-cbom/tests/schemas/cyclonedx-2.0/

ENV CBOM_HOST_TOOLS_DIR=/app/pkic-cbom/docs/methodology \
    CBOM_HOST_TOOL_COMMIT=$PKIC_CBOM_COMMIT \
    CBOM_HOST_DATA_DIR=/data \
    CBOM_HOST_BIND=0.0.0.0 \
    CBOM_HOST_PORT=8080 \
    PYTHONDONTWRITEBYTECODE=1

USER 10001:10001
WORKDIR /app
EXPOSE 8080
VOLUME ["/data"]

# Readiness, not liveness: "healthy" means a run started now would run in the
# sandbox, with room for it (docs/deploy.md, "Health"). /healthz only says the
# process answers. The webhook receiver, run from this image, sets
# CBOM_HOST_HEALTH_URL to its own /readyz.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["python", "-I", "-c", "import os, sys, urllib.request; sys.exit(0 if urllib.request.urlopen(os.environ.get('CBOM_HOST_HEALTH_URL') or 'http://127.0.0.1:8080/readyz', timeout=4).status == 200 else 1)"]

# On SIGTERM (docker stop) the service stops taking requests, lets running
# runs end for CBOM_HOST_SHUTDOWN_GRACE_SECONDS (8 s, within docker stop's
# 10 s), stops the rest and exits.
STOPSIGNAL SIGTERM
CMD ["python", "-I", "-B", "-m", "host"]
