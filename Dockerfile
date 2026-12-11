# EdgeHash shared image: one codebase, four independent roles via command.
# Uses only the Python standard library, so no dependency install is needed.
FROM python:3.11-slim-bookworm

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    TZ=UTC

WORKDIR /app

# Copy the package (including the web console assets).
COPY edgehash ./edgehash

# Compile once at build time to surface syntax errors early.
RUN python -m compileall -q edgehash \
    && useradd --create-home --uid 10001 edge \
    && mkdir -p /data /state \
    && chown -R edge:edge /data /state /app

EXPOSE 8080 8101 8102 8103 9090

# Default role is the gateway; Compose overrides the command per service.
USER edge
CMD ["python", "-m", "edgehash.gateway"]
