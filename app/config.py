"""
Backward-compatibility layer for app.config.
Re-exports configuration and settings singleton from guardwaf_gateway.config.
"""
from guardwaf_gateway.config import *
from guardwaf_gateway.config import settings
