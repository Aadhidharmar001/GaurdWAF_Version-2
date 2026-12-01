# GuardWAF Developer Quickstart

See [Getting Started: Five-Minute Quickstart](getting_started/quickstart.md) for the complete walkthrough, or run the standalone consumer example:

```bash
python examples/external_quickstart/agent.py
```

Key imports for Python applications:

```python
from guardwaf import (
    GuardWAF,
    GuardWAFHITLRequiredError,
    GuardWAFSecurityError,
    protect,
)

waf = GuardWAF.from_config("guardwaf.yaml")
```

For YAML schema details, see [Configuration & Policy Reference](configuration.md).
