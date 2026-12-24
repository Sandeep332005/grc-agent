# Tag only; pin to a verified @sha256:... digest via `docker buildx imagetools inspect python:3.12-slim` before release.
FROM python:3.12-slim

RUN useradd --create-home --shell /usr/sbin/nologin grc
WORKDIR /opt/grc-agent

COPY grc_agent/ ./grc_agent/
COPY controls/ ./controls/
COPY LICENSE README.md ./

USER grc
ENTRYPOINT ["python3", "-m", "grc_agent"]
CMD ["--help"]
