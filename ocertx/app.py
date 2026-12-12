from __future__ import annotations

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
    ExtensionOID = NameOID = SHA1 = crypto_ocsp = cryptography = default_backend = dsa = ec = hashes = rsa = serialization = x509 = None
    _CRYPTO_VERSION = (0, 0)


def set_no_color(flag: bool = True) -> None:
    global _NO_COLOR
    _NO_COLOR = flag
