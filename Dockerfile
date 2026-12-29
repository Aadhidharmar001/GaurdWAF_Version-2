# Multi-stage production Dockerfile for GuardWAF Gateway
# Stage 1: Build & Dependencies
FROM python:3.11-slim AS builder

WORKDIR /build

RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc libpq-dev curl && \
    rm -rf /var/lib/apt/lists/*

COPY README.md LICENSE NOTICE pyproject.toml pyproject.gateway.toml /build/
COPY guardwaf /build/guardwaf
COPY guardwaf_gateway /build/guardwaf_gateway

RUN pip wheel --no-cache-dir --no-deps --wheel-dir /build/wheels /build && \
    mkdir -p /build/gw && \
    cp README.md LICENSE NOTICE /build/gw/ && \
    cp pyproject.gateway.toml /build/gw/pyproject.toml && \
    cp -r guardwaf_gateway /build/gw/guardwaf_gateway && \
    pip wheel --no-cache-dir --no-deps --wheel-dir /build/wheels /build/gw && \
    pip install --no-cache-dir --prefix=/install --find-links /build/wheels guardwaf "guardwaf-gateway[postgres]"

# Stage 2: Final Minimal Security-Hardened Runtime
FROM python:3.11-slim AS runner

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    libpq5 curl && \
    rm -rf /var/lib/apt/lists/*

# Create unprivileged runtime user
RUN groupadd -g 10001 guardwaf && \
    useradd -u 10001 -g guardwaf -s /bin/false -m guardwaf

COPY --from=builder /install /usr/local
COPY guardwaf /app/guardwaf
COPY guardwaf_gateway /app/guardwaf_gateway
COPY rules.yaml /app/rules.yaml
COPY static /app/static

# Ensure proper ownership
RUN chown -R guardwaf:guardwaf /app

USER guardwaf:guardwaf

EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -f http://localhost:8000/health/live || exit 1

CMD ["python", "-m", "uvicorn", "guardwaf_gateway.main:app", "--host", "0.0.0.0", "--port", "8000"]
