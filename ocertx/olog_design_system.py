from __future__ import annotations

import os

class C:
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    BOLD    = "\033[1m"
    RESET   = "\033[0m"
    MAGENTA = "\033[95m"
    BLUE    = "\033[94m"
    DIM     = "\033[2m"
    ORANGE  = "\033[38;5;208m"


def color(text, clr):
    return clr + str(text) + C.RESET


def clear():
    os.system("cls" if os.name == "nt" else "clear")


def pause():
    input(color("\n[↩] Press Enter to return to main menu...", C.YELLOW))


SEP  = color("─" * 62, C.CYAN)


SEP2 = color("═" * 62, C.CYAN)


def _ok(msg):   print(f"  {color('[✔]', C.GREEN)}  {msg}")


def _warn(msg): print(f"  {color('[!]', C.ORANGE)}  {msg}")


def _err(msg):  print(f"  {color('[✘]', C.RED)}  {msg}")


def _info(msg): print(f"  {color('[*]', C.CYAN)}  {msg}")


def _hit(label, value, col=C.WHITE):
    print(color(f"  {label:<28}", C.DIM) + color(str(value), col))


def _strip_ansi(s: str) -> str:
    """Remove ANSI escape codes to get the printable length."""
    import re
    return re.sub(r'\033\[[0-9;]*m', '', s)


def _pad(s: str, width: int) -> str:
    """Pad a string (which may contain ANSI codes) to visual width."""
    visible = len(_strip_ansi(s))
    return s + " " * max(0, width - visible)
