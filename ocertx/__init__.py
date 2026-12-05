"""OCertX — X.509 Certificate Inspector."""

from .ui import TOOL, VERSION, DEV, SITE

_ORDER = ['ui', 'live', 'certs', 'display', 'ocsp', 'reports', 'actions', 'cli']

def _share_namespace():
    """Give every module the same names the original single file had, so
    later helpers are visible to earlier ones at call time."""
    import importlib
    mods = []
    ns = {}
    for name in _ORDER:
        mod = importlib.import_module(f"{__name__}.{name}")
        mods.append(mod)
        ns.update({k: v for k, v in vars(mod).items() if not k.startswith("__")})
    for mod in mods:
        vars(mod).update(ns)

_share_namespace()

__all__ = ["TOOL", "VERSION", "DEV", "SITE"]

