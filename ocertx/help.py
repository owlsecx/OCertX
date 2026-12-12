from __future__ import annotations

from .banner import show_banner
from .olog_design_system import C, color, pause

def show_help():
    show_banner()
    print(color("""
  ╔══════════════════════════════════════════════════════════╗
  ║                  OCert v2.1 — HELP                       ║
  ╠══════════════════════════════════════════════════════════╣
  ║                                                          ║
  ║  ┌─ MODULES                                              ║
  ║  │  1  Live TLS        — connect & inspect cert live     ║
  ║  │  2  Cert File       — parse PEM / DER / bundles       ║
  ║  │  3  Chain Inspect   — full chain + TLS ratings        ║
  ║  │  4  Expiry Monitor  — concurrent bulk expiry check    ║
  ║  │  5  Fingerprint     — verify against trusted value    ║
  ║  │  6  CSR Inspect     — parse certificate signing req   ║
  ║  │  7  OCSP Check      — live revocation status check    ║
  ║  │  8  Export Cert     — save live cert as PEM/DER/chain ║
  ║  │  9  SPKI Pins       — RFC 7469 pin-sha256 generator   ║
  ║  │  A  Cert Compare    — diff two hosts or cert files    ║
  ║  │  B  Convert/Split   — PEM↔DER + bundle split          ║
  ║                                                          ║
  ║  ┌─ CERTIFICATE FIELDS                                   ║
  ║  │  Subject CN/O/OU/C  ·  Issuer CN/O                    ║
  ║  │  Validity + days    ·  Key type + bits                ║
  ║  │  Sig algorithm      ·  SANs  ·  Key Usage / EKU       ║
  ║  │  Serial  ·  Is CA   ·  OCSP URL  ·  Wildcard flag     ║
  ║                                                          ║
  ║  ┌─ SECURITY SCORE                                       ║
  ║  │  EXCELLENT  90+   Valid + RSA-2048+ + SHA-256         ║
  ║  │  GOOD       70+   Minor issues                        ║
  ║  │  MODERATE   50+   Expiring soon / weak TLS            ║
  ║  │  POOR       30+   Weak key or SHA-1                   ║
  ║  │  CRITICAL   <30   Expired, MD5, or SSLv2/3            ║
  ║  │  Penalties: wildcard -5, TLS 1.0 -20, TLS 1.1 -10    ║
  ║                                                          ║
  ║  ┌─ CLI USAGE                                            ║
  ║  │  python OCertX.py --file cert.pem                     ║
  ║  │  python OCertX.py --pins cert.pem                     ║
  ║  │  python OCertX.py --host example.com --port 8443      ║
  ║                                                          ║
  ║  ┌─ OUTPUT  →  ocert_output/ (JSON + CSV)                ║
  ║                                                          ║
  ║  ┌─ OPTIONAL                                             ║
  ║  │  pip install cryptography                             ║
  ╚══════════════════════════════════════════════════════════╝
""", C.CYAN))
    pause()
