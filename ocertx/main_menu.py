from __future__ import annotations

import sys
import time

from .app import HAVE_CRYPTO
from .banner import show_banner
from .help import show_help
from .identity import DEV, SITE
from .olog_design_system import C, SEP, _warn, clear, color
from .save_helpers import action_chain, action_compare, action_convert, action_csr, action_expiry, action_export, action_file, action_fingerprint, action_live, action_ocsp, action_pins

def main_menu():
    while True:
        show_banner()
        crypto_s = (color("✔ cryptography", C.GREEN)
                    if HAVE_CRYPTO
                    else color("○ cryptography not found — pip install cryptography", C.DIM))
        print(f"  {crypto_s}")
        print()

        items = [
            ("1", "Live TLS Inspect",   "connect & inspect certificate"),
            ("2", "Certificate File",   "parse PEM or DER file / bundles"),
            ("3", "Chain Inspection",   "full chain + TLS protocol rating"),
            ("4", "Expiry Monitor",     "concurrent bulk expiry check"),
            ("5", "Fingerprint Verify", "compare against trusted fingerprint"),
            ("6", "CSR Inspect",        "parse certificate signing request"),
            ("7", "OCSP Check",         "live revocation status check"),
            ("8", "Export Cert",        "save live cert as PEM/DER/chain"),
            ("9", "SPKI Pin Generator", "RFC 7469 pin-sha256 for pinning"),
            ("A", "Cert Compare",       "diff two hosts or cert files"),
            ("B", "Convert / Split",    "PEM↔DER convert & bundle split"),
        ]
        for k, name, desc in items:
            print(f"  {color(f'[{k}]', C.CYAN)}  {color(name, C.WHITE):<26} "
                  f"{color(f'─ {desc}', C.DIM)}")

        print()
        print(f"  {color('[H]', C.YELLOW)}  {color('Help', C.YELLOW)}"
              f"                        "
              f"{color('[X]', C.RED)}  {color('Exit', C.RED)}")
        print()
        print(SEP)

        choice = input(color("[»] Select: ", C.CYAN)).strip().upper()

        if   choice == "1": action_live()
        elif choice == "2": action_file()
        elif choice == "3": action_chain()
        elif choice == "4": action_expiry()
        elif choice == "5": action_fingerprint()
        elif choice == "6": action_csr()
        elif choice == "7": action_ocsp()
        elif choice == "8": action_export()
        elif choice == "9": action_pins()
        elif choice == "A": action_compare()
        elif choice == "B": action_convert()
        elif choice == "H": show_help()
        elif choice in ("X", "Q", "0"):
            clear()
            print(color(f"\n  [✔] OCertX closed.  {DEV}  ·  {SITE}\n", C.CYAN))
            sys.exit(0)
        else:
            _warn("Invalid choice.")
            time.sleep(0.6)
