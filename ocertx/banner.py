from __future__ import annotations

from .identity import DEV, SITE, VERSION
from .olog_design_system import C, SEP, clear, color

def show_banner():
    clear()
    print(color("""
  ██████╗  ██████╗███████╗██████╗ ████████╗
 ██╔═══██╗██╔════╝██╔════╝██╔══██╗╚══██╔══╝
 ██║   ██║██║     █████╗  ██████╔╝   ██║
 ██║   ██║██║     ██╔══╝  ██╔══██╗   ██║
 ╚██████╔╝╚██████╗███████╗██║  ██║   ██║
  ╚═════╝  ╚═════╝╚══════╝╚═╝  ╚═╝   ╚═╝""", C.CYAN))
    print(color("  OCertX", C.CYAN + C.BOLD) +
          color(f"  —  X.509 Certificate Inspector  {VERSION}", C.WHITE))
    print(color(f"  {DEV}", C.CYAN) + color(f"  ·  {SITE}", C.CYAN))
    print(SEP)


def _ask(prompt, default=""):
    suffix = (color(f" [{default}]", C.DIM) if default else "")
    try:
        raw = input(
            color(f"[»] {prompt}", C.CYAN) + suffix +
            color(": ", C.CYAN)
        ).strip()
    except EOFError:
        return default
    return raw if raw else default
