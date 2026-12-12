from __future__ import annotations

from .app import ExtensionOID, NameOID, default_backend, dsa, ec, rsa, serialization, x509

import base64
import datetime
import hashlib
from pathlib import Path

from .app import HAVE_CRYPTO, _CRYPTO_VERSION
from .identity import EKU_NAMES
from .olog_design_system import C

def _fingerprint(der: bytes) -> dict:
    return {
        "SHA-256": hashlib.sha256(der).hexdigest(),
        "SHA-1":   hashlib.sha1(der).hexdigest(),
        "MD5":     hashlib.md5(der).hexdigest(),
    }


def _spki_pin(der: bytes) -> str:
    """Compute RFC 7469 SPKI pin-sha256 (base64). Requires cryptography."""
    if not HAVE_CRYPTO:
        return ""
    try:
        cert = x509.load_der_x509_certificate(der, default_backend())
        spki = cert.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return base64.b64encode(hashlib.sha256(spki).digest()).decode("ascii")
    except Exception:
        return ""


def _load_cert_file(path: str) -> bytes:
    """Load PEM or DER cert file and return DER bytes."""
    raw = Path(path).read_bytes()
    if b"-----BEGIN" in raw:
        if HAVE_CRYPTO:
            cert = x509.load_pem_x509_certificate(raw, default_backend())
            return cert.public_bytes(serialization.Encoding.DER)
        body = []
        for line in raw.decode("utf-8", errors="ignore").splitlines():
            if "-----END" in line:
                break
            if line.strip() and not line.startswith("-----"):
                body.append(line.strip())
        return base64.b64decode("".join(body))
    return raw


def _load_all_pem_certs(raw: bytes) -> list:
    """Split a PEM bundle into a list of DER certificate bytes."""
    if b"-----BEGIN" not in raw:
        return [raw]
    certs = []
    text = raw.decode("utf-8", errors="ignore")
    chunks = text.split("-----BEGIN ")
    for chunk in chunks:
        if not chunk.strip():
            continue
        header = chunk.split("-----", 1)[0].upper()
        if "CERTIFICATE" not in header or "REQUEST" in header:
            continue
        block = ("-----BEGIN " + chunk).encode()
        if HAVE_CRYPTO:
            try:
                cert = x509.load_pem_x509_certificate(block, default_backend())
                certs.append(cert.public_bytes(serialization.Encoding.DER))
            except Exception:
                continue
        else:
            body = []
            for line in block.decode("utf-8", errors="ignore").splitlines():
                if "-----END" in line:
                    break
                if line.strip() and not line.startswith("-----"):
                    body.append(line.strip())
            try:
                certs.append(base64.b64decode("".join(body)))
            except Exception:
                continue
    return certs


def _hostname_matches(hostname: str, info: dict) -> tuple:
    """Check if hostname matches cert CN/SANs (incl. wildcards)."""
    import fnmatch
    hostname = (hostname or "").lower().rstrip(".")
    candidates = []
    cn = info.get("subject_cn", "")
    if cn:
        candidates.append(cn.lower())
    for s in info.get("san_dns", info.get("san", [])):
        s = str(s)
        if s.lower().startswith("dns:"):
            s = s[4:].strip()
        if s.lower().startswith("ip address:") or s.lower().startswith("ip:"):
            continue
        candidates.append(s.lower().rstrip("."))
    for name in candidates:
        if name.startswith("*."):
            labels_h = hostname.split(".")
            labels_n = name.split(".")
            if len(labels_h) == len(labels_n) and hostname.endswith(name[1:]):
                if labels_h[0] and labels_h[0] != "*":
                    return True, name, "wildcard SAN/CN match"
            if fnmatch.fnmatch(hostname, name) and len(labels_h) == len(labels_n):
                return True, name, "wildcard match"
        elif hostname == name:
            return True, name, "exact match"
    return False, "", f"no match among {len(candidates)} name(s)"


def _now_utc():
    return datetime.datetime.now(datetime.timezone.utc)


def _days_until(dt: datetime.datetime) -> int:
    now = _now_utc()
    if not dt.tzinfo:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return (dt - now).days


def _expiry_color(days: int) -> str:
    if days < 0:    return C.RED + C.BOLD
    elif days < 30: return C.RED
    elif days < 90: return C.ORANGE
    else:           return C.GREEN


def _parse_cert_dict(cert_dict: dict) -> dict:
    """Parse ssl.getpeercert() into clean dict."""
    result = {}
    subj = {}
    for item in cert_dict.get("subject", []):
        for k, v in item: subj[k] = v
    result["subject"] = subj

    iss = {}
    for item in cert_dict.get("issuer", []):
        for k, v in item: iss[k] = v
    result["issuer"] = iss

    result["not_before"] = cert_dict.get("notBefore", "")
    result["not_after"]  = cert_dict.get("notAfter",  "")

    sans = []
    for typ, val in cert_dict.get("subjectAltName", []):
        sans.append(f"{typ}: {val}")
    result["san"]     = sans
    result["serial"]  = cert_dict.get("serialNumber", "")
    result["version"] = cert_dict.get("version", "")
    return result


def _get_not_valid_before(cert):
    """Compatibility wrapper for not_valid_before across cryptography versions."""
    if _CRYPTO_VERSION >= (42, 0):
        return cert.not_valid_before_utc
    dt = cert.not_valid_before
    if not dt.tzinfo:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt


def _get_not_valid_after(cert):
    """Compatibility wrapper for not_valid_after across cryptography versions."""
    if _CRYPTO_VERSION >= (42, 0):
        return cert.not_valid_after_utc
    dt = cert.not_valid_after
    if not dt.tzinfo:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt


def _parse_cert_crypto(der: bytes) -> dict:
    """Full parsing using cryptography library."""
    if not HAVE_CRYPTO:
        return {}
    cert = x509.load_der_x509_certificate(der, default_backend())
    result = {}

    def _nf(name, oid):
        try:    return name.get_attributes_for_oid(oid)[0].value
        except Exception: return ""

    result["subject_cn"] = _nf(cert.subject, NameOID.COMMON_NAME)
    result["subject_o"]  = _nf(cert.subject, NameOID.ORGANIZATION_NAME)
    result["subject_ou"] = _nf(cert.subject, NameOID.ORGANIZATIONAL_UNIT_NAME)
    result["subject_c"]  = _nf(cert.subject, NameOID.COUNTRY_NAME)
    result["issuer_cn"]  = _nf(cert.issuer,  NameOID.COMMON_NAME)
    result["issuer_o"]   = _nf(cert.issuer,  NameOID.ORGANIZATION_NAME)
    try:
        result["subject_dn"] = cert.subject.rfc4514_string()
        result["issuer_dn"]  = cert.issuer.rfc4514_string()
    except Exception:
        result["subject_dn"] = ""
        result["issuer_dn"]  = ""

    result["serial"]     = format(cert.serial_number, "x")
    result["serial_dec"] = str(cert.serial_number)
    result["version"]    = str(cert.version)

    nb = _get_not_valid_before(cert)
    na = _get_not_valid_after(cert)
    result["not_before"] = nb.isoformat()
    result["not_after"]  = na.isoformat()
    result["days_left"]  = _days_until(na)
    result["is_ca"]      = False
    result["self_signed"] = (cert.subject == cert.issuer)

    # Public key
    pub = cert.public_key()
    if isinstance(pub, rsa.RSAPublicKey):
        result["key_type"] = "RSA"
        result["key_bits"] = pub.key_size
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        result["key_type"] = "EC"
        result["key_bits"] = pub.key_size
        result["curve"]    = pub.curve.name
    elif isinstance(pub, dsa.DSAPublicKey):
        result["key_type"] = "DSA"
        result["key_bits"] = pub.key_size
    else:
        result["key_type"] = "Unknown"
        result["key_bits"] = 0

    # Signature algorithm
    try:    result["sig_algo"] = cert.signature_hash_algorithm.name
    except Exception: result["sig_algo"] = "unknown"

    # SANs
    try:
        san_ext = cert.extensions.get_extension_for_oid(
            ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        result["san_dns"] = [str(n) for n in san_ext.value.get_values_for_type(x509.DNSName)]
        result["san"] = (
            result["san_dns"] +
            [str(n) for n in san_ext.value.get_values_for_type(x509.IPAddress)]
        )
    except Exception:
        result["san"] = []
        result["san_dns"] = []

    # CA flag
    try:
        bc = cert.extensions.get_extension_for_oid(
            ExtensionOID.BASIC_CONSTRAINTS)
        result["is_ca"] = bc.value.ca
    except Exception:
        pass

    # Key Usage
    try:
        ku = cert.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE)
        usages = []
        for attr in ("digital_signature", "key_encipherment",
                     "key_cert_sign", "crl_sign", "content_commitment",
                     "data_encipherment", "key_agreement"):
            try:
                if getattr(ku.value, attr):
                    usages.append(attr)
            except Exception:
                pass
        result["key_usage"] = usages
    except Exception:
        result["key_usage"] = []

    # Extended Key Usage — show names, not OIDs
    try:
        eku = cert.extensions.get_extension_for_oid(
            ExtensionOID.EXTENDED_KEY_USAGE)
        result["ext_key_usage"] = [
            EKU_NAMES.get(oid.dotted_string, oid.dotted_string)
            for oid in eku.value
        ]
    except Exception:
        result["ext_key_usage"] = []

    # OCSP / AIA
    try:
        aia = cert.extensions.get_extension_for_oid(
            ExtensionOID.AUTHORITY_INFORMATION_ACCESS)
        result["ocsp"] = [
            a.access_location.value for a in aia.value
            if a.access_method.dotted_string == "1.3.6.1.5.5.7.48.1"
        ]
        result["ca_issuers"] = [
            a.access_location.value for a in aia.value
            if a.access_method.dotted_string == "1.3.6.1.5.5.7.48.2"
        ]
    except Exception:
        result["ocsp"]       = []
        result["ca_issuers"] = []

    # CRL Distribution Points
    try:
        crl_ext = cert.extensions.get_extension_for_oid(
            ExtensionOID.CRL_DISTRIBUTION_POINTS)
        crls = []
        for dp in crl_ext.value:
            if dp.full_name:
                for name in dp.full_name:
                    crls.append(name.value)
        result["crl_urls"] = crls
    except Exception:
        result["crl_urls"] = []

    # Wildcard flag
    cn = result.get("subject_cn", "")
    result["is_wildcard"] = cn.startswith("*.") or any(
        s.startswith("*.") for s in result.get("san_dns", [])
    )

    # SPKI pin
    pin = _spki_pin(der)
    if pin:
        result["spki_pin_sha256"] = pin

    return result
