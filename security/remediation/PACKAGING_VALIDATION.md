# GuardWAF Packaging & Distribution Validation

**Build Command:** `.venv\Scripts\python.exe scripts/build_release.py`  
**Metadata Validation Command:** `.venv\Scripts\python.exe -m twine check dist/*`  
**PyPI / TestPyPI Publishing Status:** **Not Published** (local `dist/` artifacts only, per release policy).

---

## 1. Distribution Artifact Isolation Inspection

| Artifact | File Count | Isolation & Contents Verification | `twine check` |
| :--- | :---: | :--- | :---: |
| `dist/guardwaf-1.0.0b2-py3-none-any.whl` | 113 | Zero `guardwaf_gateway/` files, zero tests/DBs/remediation files (`leaks=[]`). | **PASSED** |
| `dist/guardwaf-1.0.0b2.tar.gz` | 143 | Isolated via `SDK_MANIFEST`: zero `/guardwaf_gateway/` sources. | **PASSED** |
| `dist/guardwaf_gateway-1.0.0b2-py3-none-any.whl` | 48 | Zero `guardwaf/` files, includes `guardwaf_gateway/proxy/quota.py`, zero leaks (`leaks=[]`). | **PASSED** |
| `dist/guardwaf_gateway-1.0.0b2.tar.gz` | 69 | Isolated via `GATEWAY_MANIFEST`: zero `/guardwaf/` sources, includes `quota.py`. | **PASSED** |

---

## 2. Clean Non-Editable External Installations (`E:\AI_projects\guardwaf-audit-consumer`)

All consumer validations ran strictly outside `E:\AI_projects\GuardWAF-version2` with zero `-e` editable installs and zero `PYTHONPATH` pointing to the source repository:

| Check | Python Version | Install Source | Observed Verification Output | Result |
| :--- | :---: | :--- | :--- | :---: |
| SDK Clean Wheel | **3.10.22** | `.whl` | `.venv-rem-310\lib\site-packages\guardwaf\__init__.py`; `gateway_absent=true`; rate=2/2, budget=$100/$100, HITL hold=0. | **PASS** |
| SDK Clean Wheel | **3.11.18** | `.whl` | `.venv-rem-311\Lib\site-packages\guardwaf\__init__.py`; `gateway_absent=true`; rate=2/2, budget=$100/$100, HITL hold=0. | **PASS** |
| SDK Clean Wheel | **3.12.16** | `.whl` | `.venv-rem-312\Lib\site-packages\guardwaf\__init__.py`; `gateway_absent=true`; rate=2/2, budget=$100/$100, HITL hold=0. | **PASS** |
| SDK Clean Wheel | **3.13.6** | `.whl` | `.venv-rem-313\Lib\site-packages\guardwaf\__init__.py`; `gateway_absent=true`; rate=2/2, budget=$100/$100, HITL hold=0. | **PASS** |
| Python 3.9 Gate | **3.9.25** | `.whl` | Rejected cleanly by `uv`: `guardwaf==1.0.0b2 depends on Python>=3.10` (`MED-02`). | **PASS** |
| Source Builds | **3.12.16** | `--no-binary` `.tar.gz` (both) | `SDIST_INSTALL_OK`; compiled and enforced SQLi block cleanly from `.venv-clean-sdist`. | **PASS** |
| Extras Integration | **3.13.6** | `.whl[control-plane]` + extras | Real `langchain-core` `@tool` (.invoke/.ainvoke), `langgraph` `ToolNode`, `crewai` `BaseTool`, `mcp.types.Tool`, Control Plane `401` checks PASS. | **PASS** |
| Gateway + `[postgres]` | **3.13.6** | `.whl[postgres]` | Resolved `psycopg 3.3.9`; 2-worker Uvicorn concurrency PASS; `validate-policy` PASS (`[VALID]`); `--version` = `GuardWAF Gateway 1.0.0b2`. | **PASS** |

---

## 3. CLI Verification Inside Clean Packages

- `guardwaf-gateway --version` -> `GuardWAF Gateway 1.0.0b2`
- `guardwaf-gateway validate-policy guardwaf/default_rules.yaml` -> `[VALID] Policy 'unified_agent_security_policy' (v2.0.0) syntax and schema passed.`
- `guardwaf verify-bundle` -> Exit `1` without verification key or on forged signature; Exit `0` only with valid SHA-256 digest + matching HMAC signature.
- `guardwaf runtime-status` -> Outputs genuine SDK version, env state, secret key configuration status, detected policy path, and local SQLite state file existence.
