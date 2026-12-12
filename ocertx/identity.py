from __future__ import annotations

from pathlib import Path

TOOL    = "OCertX"


VERSION = "v1.0"


DEV     = "khaled.s.haddad"


SITE    = "owlsec.org"


YEAR    = "2026"


OUTPUT_DIR = Path("ocert_output")


EKU_NAMES = {
    "1.3.6.1.5.5.7.3.1":  "serverAuth",
    "1.3.6.1.5.5.7.3.2":  "clientAuth",
    "1.3.6.1.5.5.7.3.3":  "codeSigning",
    "1.3.6.1.5.5.7.3.4":  "emailProtection",
    "1.3.6.1.5.5.7.3.8":  "timeStamping",
    "1.3.6.1.5.5.7.3.9":  "OCSPSigning",
    "2.5.29.37.0":         "anyExtendedKeyUsage",
}
