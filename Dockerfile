# Stage 1: Node.js Assets — compile Tailwind CSS
FROM node:20-alpine AS assets

WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY tailwind.config.js ./
COPY static/css/input.css ./static/css/input.css
COPY apps/ ./apps/
COPY templates/ ./templates/
COPY auth_bridge/templates/ ./auth_bridge/templates/
COPY auth_bridge/static/ ./auth_bridge/static/
RUN npm run build:css

# Stage 2: Builder — compile native Rust crypto + Python dependencies
FROM python:3.12-slim AS builder

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Install system compilation toolchains and database headers
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    curl \
    gcc \
    libpq-dev \
    git \
    && rm -rf /var/lib/apt/lists/*

# Install the standard Rust compiler toolchain
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
ENV PATH="/root/.cargo/bin:${PATH}"

# Inject the modern uv packager tool layer
COPY --from=ghcr.io/astral-sh/uv:latest /uv /uvx /bin/

# Copy dependency manifests, Rust crate source, and sync production virtual environment
COPY pyproject.toml uv.lock Cargo.toml Cargo.lock ./
COPY crates/ ./crates/
COPY src/ ./src/
RUN uv sync --no-dev

# Install maturin via uv tool (isolated from project venv)
RUN uv tool install 'maturin>=1.0,<2.0'

# Compile the _crypto.abi3.so PyO3 extension via maturin
RUN uv tool run maturin build --release --out /app/dist && \
    uv pip install /app/dist/*.whl && \
    uv tool uninstall maturin

# Locate the compiled _crypto .so for the final stage to reference
RUN mkdir -p /app/_crypto_dist && \
    cp $(find /app/.venv/lib -name '_crypto*.so' -print -quit) /app/_crypto_dist/ && \
    echo "Located _crypto at:" && ls -la /app/_crypto_dist/

# Copy source files including templates and static
COPY . .

# Ensure static directory exists
RUN mkdir -p /app/static/css

# Copy compiled Tailwind CSS from assets stage before collectstatic
COPY --from=assets /app/static/css/output.css /app/static/css/output.css

# Run collectstatic with compiled output.css
ENV DJANGO_SETTINGS_MODULE=config.settings
RUN /app/.venv/bin/python manage.py collectstatic --noinput --clear

# Stage 2: Slim runtime — production image
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PATH="/app/.venv/bin:${PATH}"

# Install runtime-only database adapter library
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpq5 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy the fully-resolved virtual environment from builder
COPY --from=builder /app/.venv /app/.venv

# Copy harvested static assets
COPY --from=builder /app/staticfiles /app/staticfiles

# Copy application source (needed for Django app discovery)
COPY --from=builder /app/config /app/config
COPY --from=builder /app/auth_bridge /app/auth_bridge
COPY --from=builder /app/apps /app/apps
COPY --from=builder /app/manage.py /app/manage.py
COPY --from=builder /app/pyproject.toml /app/pyproject.toml

# Copy the compiled _crypto.abi3.so (located via find in builder)
# so the sys.path fallback in settings.py picks it up
COPY --from=builder /app/_crypto_dist/_crypto*.so /app/src/iyou_idp/
COPY --from=builder /app/src/iyou_idp/__init__.py /app/src/iyou_idp/__init__.py

RUN mkdir -p /app/static

# Copy and secure the entrypoint
COPY docker-entrypoint.sh /docker-entrypoint.sh
RUN chmod 755 /docker-entrypoint.sh

# Enforce non-root user for security hardening
RUN addgroup --system --gid 1001 app && \
    adduser --system --uid 1001 --ingroup app --no-create-home app
USER app

# Standard cluster container health check against the auth endpoint
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/auth/challenge/')" || exit 1

ENTRYPOINT ["/docker-entrypoint.sh"]
