"""Anwendungsname und Version im Format x.y.z mit optionalem -dev-Suffix."""

APP_NAME = "DNS-Tools"
VERSION = "1.0.0-dev"
__version__ = VERSION


def user_agent(suffix=None):
    base = f"{APP_NAME}/{VERSION}"
    return f"{base} {suffix}" if suffix else base
