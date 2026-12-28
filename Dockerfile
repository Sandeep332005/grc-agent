# Tag only; pin to a verified @sha256:... digest via `docker buildx imagetools inspect python:3.12-slim` before release.
FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/* \
    && git config --system --add safe.directory '*' \
    && useradd --create-home --shell /usr/sbin/nologin grc
WORKDIR /opt/grc-agent

COPY grc_agent/ ./grc_agent/
COPY LICENSE README.md ./

USER grc
ENTRYPOINT ["python3", "-m", "grc_agent"]
CMD ["--help"]
