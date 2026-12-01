"""
GuardWAF Gateway executable module entry point.
Enables running the gateway via: python -m guardwaf_gateway run [options]
"""

from guardwaf_gateway.cli import main

if __name__ == "__main__":
    main()
