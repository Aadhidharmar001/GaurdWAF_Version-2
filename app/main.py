"""
Backward-compatibility facade for app.main.
Re-exports the application and core interfaces from guardwaf_gateway.main.
"""
from guardwaf_gateway.main import *  # noqa: F403
from guardwaf_gateway.main import app
