# Nimbus Notes challenge image.
#
# Base image and all Python dependencies are pinned to exact versions
# (see app/requirements.txt) so that `docker compose build` produces a
# byte-for-byte-equivalent environment on every machine -- required by the
# assignment brief ("Pin versions so the build is deterministic").
#
# python:3.12.5-slim-bookworm is pinned by full version+codename (not just
# `3.12-slim`) for the same reason: floating tags are re-pointed upstream to
# newer patch releases over time, which would silently change the build.
# Reference: https://docs.docker.com/build/building/best-practices/#pin-base-image-versions
FROM python:3.12.5-slim-bookworm

# Run the service as a non-root, unprivileged user.
# Reference: https://docs.docker.com/build/building/best-practices/#user
RUN useradd --create-home --uid 1000 --shell /usr/sbin/nologin nimbus

WORKDIR /app

# Copy only the dependency manifest first so Docker's layer cache is not
# invalidated by application-code edits during iteration.
COPY app/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app/ .

RUN mkdir -p /var/log/challenge \
    && chown -R nimbus:nimbus /app /var/log/challenge

USER nimbus

ENV PYTHONUNBUFFERED=1 \
    EVENTS_LOG_PATH=/var/log/challenge/events.log \
    FLAG_FILE_PATH=/app/flag.txt \
    BIND_HOST=0.0.0.0 \
    BIND_PORT=8080 \
    INTERNAL_PORT=8091

# Only the public port is exposed. The internal registry (INTERNAL_PORT,
# bound to 127.0.0.1 inside internal_service.py) is never published -- see
# docker-compose.yml. That is the network boundary the SSRF stage is meant
# to defeat; it must never be relaxed here.
EXPOSE 8080

HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/', timeout=2)" || exit 1

CMD ["python", "app.py"]
