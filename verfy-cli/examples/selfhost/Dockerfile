# The Verfy ACS Guardian in a container: frameworks with an OWASP Agent Control Standard adapter ask it before each
# tool call, and it answers with this policy and keeps a signed receipt of each answer. Verfy Cloud is not needed.
FROM python:3.12.8-slim

ARG VERFY_VERSION=0.43.0
RUN pip install --no-cache-dir "verfy==${VERFY_VERSION}" \
 && useradd --create-home --uid 10001 verfy \
 && mkdir /data && chown verfy /data

COPY --chmod=0755 entrypoint.sh /usr/local/bin/verfy-guardian
USER verfy
ENV VERFY_HOME=/data
EXPOSE 8787
HEALTHCHECK --interval=5s --timeout=3s --retries=12 CMD ["python", "-c", "import socket; socket.create_connection(('127.0.0.1', 8787), 2)"]
ENTRYPOINT ["verfy-guardian"]
