from .display import *  # noqa: F401,F403
from . import display as _display
globals().update({k: v for k, v in vars(_display).items() if not k.startswith("__")})

# ═══════════════════════════════════════════════════════════════
#  OCSP REVOCATION CHECK
# ═══════════════════════════════════════════════════════════════

def _check_ocsp(cert_der: bytes, issuer_der: bytes,
                ocsp_url: str, timeout: int = 8) -> dict:
    """
    Query OCSP responder and return revocation status.
    Requires cryptography library.
    """
    if not HAVE_CRYPTO:
        return {"status": "unavailable",
                "reason": "cryptography not installed"}
    try:
        cert   = x509.load_der_x509_certificate(cert_der,   default_backend())
        issuer = x509.load_der_x509_certificate(issuer_der, default_backend())

        builder = crypto_ocsp.OCSPRequestBuilder()
        builder = builder.add_certificate(cert, issuer, SHA1())
        req     = builder.build()
        req_der = req.public_bytes(serialization.Encoding.DER)

        req_obj = urllib.request.Request(
            ocsp_url,
            data    = req_der,
            headers = {"Content-Type": "application/ocsp-request"},
            method  = "POST"
        )
        with urllib.request.urlopen(req_obj, timeout=timeout) as resp:
            resp_der = resp.read()

        response    = crypto_ocsp.load_der_ocsp_response(resp_der)
        status      = response.response_status

        if status == crypto_ocsp.OCSPResponseStatus.SUCCESSFUL:
            cert_status = response.certificate_status
            if cert_status == crypto_ocsp.OCSPCertStatus.GOOD:
                return {"status": "GOOD", "revoked": False}
            elif cert_status == crypto_ocsp.OCSPCertStatus.REVOKED:
                reason = str(response.revocation_reason or "unspecified")
                rev_at = str(response.revocation_time or "")
                return {"status": "REVOKED", "revoked": True,
                        "reason": reason, "revoked_at": rev_at}
            else:
                return {"status": "UNKNOWN", "revoked": None}
        else:
            return {"status": f"OCSP error: {status.name}", "revoked": None}

    except Exception as e:
        return {"status": f"error: {e}", "revoked": None}


