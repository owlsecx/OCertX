# ============================================================
#  Tool      : OCert — X.509 Certificate Inspector
#  Category  : OCipher / PKI & TLS
#  Purpose   : Parse and inspect X.509 certificates,
#              live SSL/TLS connection analysis, certificate
#              chain inspection, expiry monitoring,
#              fingerprint verification, PEM/DER decode,
#              CSR inspection, OCSP revocation check,
#              SPKI pin generation, certificate compare,
#              hostname match, PEM/DER convert & bundle split,
#              certificate export, and JSON/CSV export.
#  Developer : khaled.s.haddad
#  Website   : owlsec.org
#  Version   : v2.1
#  Year      : 2026
# ============================================================
#
#  Standard library only for core features.
#  Optional: pip install cryptography
#            (for full X.509 field parsing)
#
# ============================================================

import os
import sys
import ssl
import csv
import json
import time
import socket
import hashlib
import base64
import argparse
import datetime
import binascii
import urllib.request
import concurrent.futures
from pathlib import Path
from urllib.parse import urlparse


# ── Optional cryptography library ─────────────────────────────
try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa, ec, dsa
    from cryptography.x509.oid import NameOID, ExtensionOID
    from cryptography.hazmat.backends import default_backend
    from cryptography.x509 import ocsp as crypto_ocsp
    from cryptography.hazmat.primitives.hashes import SHA1
    import cryptography
    _CRYPTO_VERSION = tuple(int(x) for x in cryptography.__version__.split(".")[:2])
    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False
    _CRYPTO_VERSION = (0, 0)


# ═══════════════════════════════════════════════════════════════
#  OLog Design System
# ═══════════════════════════════════════════════════════════════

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


# ═══════════════════════════════════════════════════════════════
#  IDENTITY
# ═══════════════════════════════════════════════════════════════

TOOL    = "OCert"
VERSION = "v2.1"
DEV     = "khaled.s.haddad"
SITE    = "owlsec.org"
YEAR    = "2026"

OUTPUT_DIR = Path("ocert_output")

# EKU OID → human-readable name
EKU_NAMES = {
    "1.3.6.1.5.5.7.3.1":  "serverAuth",
    "1.3.6.1.5.5.7.3.2":  "clientAuth",
    "1.3.6.1.5.5.7.3.3":  "codeSigning",
    "1.3.6.1.5.5.7.3.4":  "emailProtection",
    "1.3.6.1.5.5.7.3.8":  "timeStamping",
    "1.3.6.1.5.5.7.3.9":  "OCSPSigning",
    "2.5.29.37.0":         "anyExtendedKeyUsage",
}


# ═══════════════════════════════════════════════════════════════
#  BANNER
# ═══════════════════════════════════════════════════════════════

def show_banner():
    clear()
    print(color("""
  ██████╗  ██████╗███████╗██████╗ ████████╗
 ██╔═══██╗██╔════╝██╔════╝██╔══██╗╚══██╔══╝
 ██║   ██║██║     █████╗  ██████╔╝   ██║
 ██║   ██║██║     ██╔══╝  ██╔══██╗   ██║
 ╚██████╔╝╚██████╗███████╗██║  ██║   ██║
  ╚═════╝  ╚═════╝╚══════╝╚═╝  ╚═╝   ╚═╝""", C.CYAN))
    print(color("  OCert", C.CYAN + C.BOLD) +
          color(f"  —  X.509 Certificate Inspector  {VERSION}", C.WHITE))
    print(color(f"  {DEV}", C.CYAN) + color(f"  ·  {SITE}", C.CYAN))
    print(SEP)


# ═══════════════════════════════════════════════════════════════
#  INPUT HELPERS
# ═══════════════════════════════════════════════════════════════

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


