from .ui import *  # noqa: F401,F403
from . import ui as _ui
globals().update({k: v for k, v in vars(_ui).items() if not k.startswith("__")})

# ═══════════════════════════════════════════════════════════════
#  SSL LIVE FETCH
# ═══════════════════════════════════════════════════════════════

def _fetch_live_cert(host: str, port: int = 443,
                     timeout: int = 10) -> tuple:
    """Fetch live SSL certificate. Returns (der, dict, proto, cipher)."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode    = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            return (
                ssock.getpeercert(binary_form=True),
                ssock.getpeercert(),
                ssock.version(),
                ssock.cipher(),
            )


def _fetch_chain(host: str, port: int = 443,
                  timeout: int = 10) -> list:
    """Fetch full certificate chain as list of DER bytes."""
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode    = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                try:
                    # Python 3.10+: get_verified_chain() returns ssl.Certificate objects
                    chain = ssock.get_verified_chain()
                    result = []
                    for c in chain:
                        try:
                            # ssl.Certificate.public_bytes uses ssl.Encoding
                            der = c.public_bytes(ssl.Encoding.DER)
                        except AttributeError:
                            # Fallback: try with cryptography encoding if available
                            if HAVE_CRYPTO:
                                der = c.public_bytes(serialization.Encoding.DER)
                            else:
                                break
                        result.append(der)
                    return result
                except AttributeError:
                    # Python < 3.10: fallback to leaf cert only
                    der = ssock.getpeercert(binary_form=True)
                    return [der] if der else []
    except Exception:
        return []


