# GuardWAF Installation Guide

GuardWAF supports **Python 3.10, 3.11, 3.12, and 3.13** (`requires-python >= 3.10`).

---

## 1. Install the Core Python SDK (`guardwaf`)

The core SDK runs in-process with minimal dependencies (`pydantic`, `pyyaml`, `pyjwt`) and no external database or network server requirements.

```bash
python -m venv .venv
# Linux / macOS:
source .venv/bin/activate
# Windows PowerShell:
# .venv\Scripts\Activate.ps1

pip install --upgrade pip
pip install guardwaf
```

### Optional SDK Extras

Install only the integrations your application uses:

```bash
pip install "guardwaf[langchain]"       # langchain-core tools
pip install "guardwaf[langgraph]"       # langgraph node / tool gating
pip install "guardwaf[crewai]"          # crewai agent tools
pip install "guardwaf[mcp]"             # Model Context Protocol (MCP) SDK
pip install "guardwaf[redis]"           # RedisStateStore multi-process backend
pip install "guardwaf[sql]"             # sqlparse support
pip install "guardwaf[observability]"   # prometheus-client + opentelemetry-api
pip install "guardwaf[all]"             # All optional SDK integrations
```

---

## 2. Install the Standalone HTTP Gateway (`guardwaf-gateway`)

If you want a process-isolated HTTP reverse proxy (`POST /proxy/tool`), install `guardwaf-gateway`:

```bash
pip install guardwaf-gateway

# Include PostgreSQL driver (psycopg3) for production deployments:
pip install "guardwaf-gateway[postgres]"
```

Verify both CLI entry points:

```bash
guardwaf --help
guardwaf-gateway --version
```

---

## 3. Installing Pre-Release Local Build Artifacts (Before PyPI Publication)

If `guardwaf` is not yet published to your package index, build and install from local artifacts without using editable mode (`-e`):

```bash
# In the GuardWAF repo:
python scripts/build_release.py
twine check dist/*

# In your separate application virtualenv:
pip install dist/guardwaf-1.0.0b2-py3-none-any.whl
pip install --find-links dist dist/guardwaf_gateway-1.0.0b2-py3-none-any.whl
```

---

## 4. Verifying Your Installation

Run outside the GuardWAF repository directory:

```bash
python -c "import guardwaf; print('GuardWAF:', guardwaf.__version__, guardwaf.__file__)"
guardwaf presets
```

Expected output confirms `guardwaf` loads from your virtualenv's `site-packages` directory and lists built-in presets (`standard`, `strict`, `fintech`, `devops`, `rag`).
