from .certs import *  # noqa: F401,F403
from . import certs as _certs
globals().update({k: v for k, v in vars(_certs).items() if not k.startswith("__")})

# ═══════════════════════════════════════════════════════════════
#  DISPLAY HELPERS
# ═══════════════════════════════════════════════════════════════

def _print_cert_summary(info: dict, fps: dict,
                         proto: str = "", cipher: tuple = None):
    print()
    print(color("  ┌─ SUBJECT", C.YELLOW + C.BOLD))
    cn = info.get("subject_cn") or info.get("subject", {}).get("commonName", "?")
    o  = info.get("subject_o")  or info.get("subject", {}).get("organizationName", "")
    ou = info.get("subject_ou") or info.get("subject", {}).get("organizationalUnitName", "")
    c  = info.get("subject_c")  or info.get("subject", {}).get("countryName", "")
    _hit("Common Name",  cn, C.WHITE)
    if o:  _hit("Organization", o)
    if ou: _hit("Org Unit",     ou)
    if c:  _hit("Country",      c)
    if info.get("is_wildcard"):
        _warn("Wildcard certificate  (*.domain)")
    if info.get("self_signed"):
        _warn("Self-signed certificate")

    print()
    print(color("  ┌─ ISSUER", C.YELLOW + C.BOLD))
    icn = info.get("issuer_cn") or info.get("issuer", {}).get("commonName", "?")
    io  = info.get("issuer_o")  or info.get("issuer", {}).get("organizationName", "")
    _hit("Common Name",   icn)
    if io: _hit("Organization", io)

    # Validity
    print()
    print(color("  ┌─ VALIDITY", C.YELLOW + C.BOLD))
    nb   = info.get("not_before", "")
    na   = info.get("not_after",  "")
    _hit("Not Before", nb)
    days = info.get("days_left")
    if days is None:
        try:
            na_dt = datetime.datetime.strptime(na, "%b %d %H:%M:%S %Y %Z")
            days  = _days_until(na_dt)
        except Exception:
            pass
    if days is not None:
        exp_col = _expiry_color(days)
        tag     = ("  ← EXPIRED!"        if days < 0  else
                   "  ← EXPIRING SOON!"  if days < 30 else "")
        _hit("Not After",
             str(na) + color(f"  ({abs(days)} days{tag})", exp_col), "")
        _hit("Days remaining",
             days if days >= 0 else f"EXPIRED {abs(days)} days ago",
             exp_col)
    else:
        _hit("Not After", na)

    # Key
    kt = info.get("key_type", "")
    kb = info.get("key_bits", 0)
    if kt:
        print()
        print(color("  ┌─ PUBLIC KEY", C.YELLOW + C.BOLD))
        kb_col = C.GREEN if (
            (kt == "RSA" and kb >= 2048) or
            (kt == "EC"  and kb >= 256)
        ) else C.RED
        _hit("Algorithm", f"{kt}  {kb}-bit", kb_col)
        if info.get("curve"):    _hit("Curve",          info["curve"])
        if info.get("sig_algo"): _hit("Signature Algo", info["sig_algo"])

    # Metadata
    print()
    print(color("  ┌─ CERTIFICATE METADATA", C.YELLOW + C.BOLD))
    _hit("Serial",  str(info.get("serial", ""))[:40])
    _hit("Version", info.get("version", ""))
    _hit("Is CA",
         color("Yes", C.YELLOW) if info.get("is_ca") else color("No", C.DIM), "")

    # SANs
    sans = info.get("san", [])
    if sans:
        print()
        print(color(f"  ┌─ SUBJECT ALT NAMES ({len(sans)})", C.YELLOW + C.BOLD))
        for s in sans[:10]:
            print(f"    {color(str(s), C.CYAN)}")
        if len(sans) > 10:
            print(color(f"    … +{len(sans)-10} more", C.DIM))

    # Key Usage
    ku  = info.get("key_usage", [])
    eku = info.get("ext_key_usage", [])
    if ku:
        print()
        _hit("Key Usage", "  ".join(ku), C.DIM)
    if eku:
        _hit("Ext Key Usage", "  ".join(eku), C.DIM)

    # TLS session
    if proto:
        print()
        print(color("  ┌─ TLS SESSION", C.YELLOW + C.BOLD))
        proto_col = (C.GREEN  if "1.3" in proto else
                     C.YELLOW if "1.2" in proto else C.RED)
        _hit("Protocol",    proto, proto_col)
        if cipher:
            _hit("Cipher suite", cipher[0])
            _hit("Key length",   f"{cipher[2]} bits")

    # Fingerprints
    print()
    print(color("  ┌─ FINGERPRINTS", C.YELLOW + C.BOLD))
    for algo, fp in fps.items():
        grp = ":".join(fp[i:i+2].upper() for i in range(0, len(fp), 2))
        _hit(algo, (grp[:48] + "…") if len(grp) > 48 else grp, C.DIM)

    pin = info.get("spki_pin_sha256", "")
    if pin:
        print()
        print(color("  ┌─ SPKI PIN (RFC 7469)", C.YELLOW + C.BOLD))
        _hit("pin-sha256", pin, C.GREEN)

    if info.get("crl_urls"):
        print()
        print(color("  ┌─ CRL DISTRIBUTION", C.YELLOW + C.BOLD))
        for u in info["crl_urls"][:5]:
            print(f"    {color(u, C.DIM)}")


def _cert_score(info: dict, proto: str = "") -> tuple:
    """Rate certificate security. Returns (score, label, col, issues)."""
    score  = 100
    issues = []

    days = info.get("days_left", 999)
    if isinstance(days, int):
        if days < 0:
            score -= 40
            issues.append("EXPIRED")
        elif days < 30:
            score -= 20
            issues.append("Expiring soon")
        elif days < 90:
            score -= 5
            issues.append("Expiring within 90 days")

    kt = info.get("key_type", "")
    kb = info.get("key_bits", 2048)
    if kt == "RSA" and kb < 2048:
        score -= 30
        issues.append(f"Weak RSA ({kb}-bit)")
    elif kt == "EC" and kb < 256:
        score -= 20
        issues.append(f"Weak EC ({kb}-bit)")

    sig = info.get("sig_algo", "").lower()
    if "md5" in sig:
        score -= 30
        issues.append("MD5 signature")
    elif "sha1" in sig:
        score -= 15
        issues.append("SHA-1 signature")

    if info.get("is_wildcard"):
        score -= 5
        issues.append("Wildcard certificate")

    if info.get("self_signed"):
        score -= 15
        issues.append("Self-signed")

    if info.get("key_type") == "DSA":
        score -= 15
        issues.append("DSA key (deprecated)")

    if proto:
        if "1.0" in proto:
            score -= 20
            issues.append("TLS 1.0 (insecure)")
        elif "1.1" in proto:
            score -= 10
            issues.append("TLS 1.1 (deprecated)")
        elif "SSL" in proto:
            score -= 40
            issues.append("SSLv2/3 (broken)")

    score = max(0, score)
    if score >= 90:   return score, "EXCELLENT", C.GREEN + C.BOLD, issues
    elif score >= 70: return score, "GOOD",      C.GREEN,          issues
    elif score >= 50: return score, "MODERATE",  C.YELLOW,         issues
    elif score >= 30: return score, "POOR",       C.ORANGE,        issues
    else:             return score, "CRITICAL",   C.RED + C.BOLD,  issues


def _print_score(score, label, score_col, issues):
    bar_n = int(score / 100 * 30)
    bar   = color("█" * bar_n, score_col) + color("░" * (30 - bar_n), C.DIM)
    print(f"  [{bar}]  {color(f'{score}/100', score_col)}  "
          f"{color(label, score_col + C.BOLD)}")
    for iss in issues:
        _warn(iss)


