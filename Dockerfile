# syntax=docker/dockerfile:1
# The baitwire CLI and runner, installed from PyPI. .github/workflows/image.yml builds it for each
# release as ghcr.io/ofbahar/baitwire:<version>.
FROM python:3.12-slim
ARG VERSION
LABEL org.opencontainers.image.source="https://github.com/ofbahar/baitwire" \
      org.opencontainers.image.description="baitwire: security scanner for LLM applications (CLI and runner)" \
      org.opencontainers.image.licenses="Apache-2.0"
# base images lag behind Debian security updates; apply them at build time
RUN apt-get update && apt-get upgrade -y --no-install-recommends && rm -rf /var/lib/apt/lists/* \
 && test -n "$VERSION" && pip install --no-cache-dir "baitwire[anthropic]==${VERSION}" \
 && useradd --system --create-home --uid 10001 baitwire \
 && mkdir -p /data /work && chown baitwire /data /work
USER baitwire
# the runner's token and the pack cache live in /data; mount a volume there to keep them
ENV XDG_CONFIG_HOME=/data/config XDG_CACHE_HOME=/data/cache PYTHONUNBUFFERED=1
VOLUME ["/data"]
WORKDIR /work
ENTRYPOINT ["baitwire"]
CMD ["--help"]
