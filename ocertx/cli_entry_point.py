from __future__ import annotations
import sys

from .identity import DEV
from .olog_design_system import clear

import argparse
from pathlib import Path

from .app import HAVE_CRYPTO
from .banner import show_banner
from .certificate_parsing import _fingerprint, _load_all_pem_certs, _parse_cert_crypto, _spki_pin
from .display_helpers import _cert_score, _print_cert_summary, _print_score
from .identity import SITE, TOOL, VERSION
from .main_menu import main_menu
from .olog_design_system import C, SEP2, _err, _hit, color
from .save_helpers import action_live

def main():
    parser = argparse.ArgumentParser(
        prog="OCertX",
        description=f"{TOOL} {VERSION} — X.509 Certificate Inspector  |  {SITE}")
    parser.add_argument("--host", help="Run live TLS inspection (non-interactive)")
    parser.add_argument("--port", type=int, default=443, help="Port (default 443)")
    parser.add_argument("--file", metavar="PATH", help="Inspect a local PEM/DER cert file")
    parser.add_argument("--pins", metavar="PATH",
                        help="Generate SPKI pins from a local cert file")
    parser.add_argument("--version", action="version",
                        version=f"{TOOL} {VERSION}")
    args = parser.parse_args()

    if args.file:
        show_banner()
        _cli_inspect_file(args.file)
    elif args.pins:
        show_banner()
        _cli_pins(args.pins)
    elif args.host:
        show_banner()
        action_live(host_arg=args.host, port_arg=args.port)
    else:
        main_menu()


def _cli_inspect_file(path: str):
    """Non-interactive local file inspect for --file."""
    try:
        raw = Path(path).read_bytes()
        ders = _load_all_pem_certs(raw) if b"-----BEGIN" in raw else [raw]
    except Exception as e:
        _err(str(e)); return
    for idx, cert_der in enumerate(ders):
        fps = _fingerprint(cert_der)
        info = _parse_cert_crypto(cert_der) if HAVE_CRYPTO else {}
        print()
        print(SEP2)
        print(color(f"  ┌─ CERTIFICATE [{idx}]", C.YELLOW + C.BOLD))
        _hit("File", Path(path).name)
        _print_cert_summary(info, fps)
        if info:
            score, label, score_col, issues = _cert_score(info)
            print()
            print(color("  ┌─ SECURITY SCORE", C.YELLOW + C.BOLD))
            _print_score(score, label, score_col, issues)
    print()
    print(SEP2)


def _cli_pins(target: str):
    """Non-interactive SPKI pin generation for --pins (local file only)."""
    if not HAVE_CRYPTO:
        _err("cryptography required"); return
    if not Path(target).exists():
        _err("Pass a local cert file to --pins (offline-safe)")
        return
    raw = Path(target).read_bytes()
    ders = _load_all_pem_certs(raw) if b"-----BEGIN" in raw else [raw]
    print()
    print(SEP2)
    for i, der in enumerate(ders):
        info = _parse_cert_crypto(der)
        pin = info.get("spki_pin_sha256") or _spki_pin(der)
        cn = info.get("subject_cn", f"cert[{i}]")
        print(f"  [{i}] {cn}")
        _hit("pin-sha256", pin, C.GREEN)
    print(SEP2)


def run() -> None:
    try:
        main()
    except EOFError:
        print(color(f"\n\n  [✔] {TOOL} closed.  {DEV}  ·  {SITE}\n", C.GREEN))
        sys.exit(0)
    except KeyboardInterrupt:
        clear()
        print(color(f"\n  [!] OCertX interrupted.  {DEV}  ·  {SITE}\n", C.YELLOW))
        sys.exit(0)
