from .reports import *  # noqa: F401,F403
from . import reports as _reports
globals().update({k: v for k, v in vars(_reports).items() if not k.startswith("__")})

# ═══════════════════════════════════════════════════════════════
#  ACTION 1 — LIVE TLS INSPECTION
# ═══════════════════════════════════════════════════════════════

def action_live(host_arg=None, port_arg=None):
    show_banner()
    print(color("  ┌─ LIVE TLS CERTIFICATE INSPECTION", C.YELLOW + C.BOLD))
    print()

    if host_arg:
        target = host_arg
        port   = port_arg or 443
    else:
        _info("Connect to a server and inspect its live SSL/TLS certificate.")
        print()
        target = _ask("Host or URL", "example.com")
        if "://" in target:
            parsed = urlparse(target)
            target = parsed.hostname or target
        try:
            port = int(_ask("Port", "443"))
        except ValueError:
            port = 443

    _info(f"Connecting to {color(target, C.WHITE)}:{port} …")

    try:
        cert_der, cert_dict, proto, cipher = _fetch_live_cert(target, port)
    except Exception as e:
        _err(f"Connection failed: {e}")
        if not host_arg:
            pause()
        return

    fps  = _fingerprint(cert_der)
    info = _parse_cert_dict(cert_dict)
    if HAVE_CRYPTO:
        info.update(_parse_cert_crypto(cert_der))

    score, label, score_col, issues = _cert_score(info, proto)
    matched, match_name, match_reason = _hostname_matches(target, info)

    print()
    print(SEP2)
    print(color("  ┌─ CERTIFICATE DETAILS", C.YELLOW + C.BOLD))
    _print_cert_summary(info, fps, proto, cipher)

    print()
    print(color("  ┌─ HOSTNAME MATCH", C.YELLOW + C.BOLD))
    if matched:
        _ok(f"Hostname '{target}' matches → {match_name} ({match_reason})")
    else:
        _err(f"Hostname '{target}' does NOT match certificate names")
        _warn(match_reason)
        issues = list(issues) + ["Hostname mismatch"]
        score = max(0, score - 25)

    # Security score
    print()
    print(color("  ┌─ SECURITY SCORE", C.YELLOW + C.BOLD))
    _print_score(score, label, score_col, issues)

    # OCSP
    if info.get("ocsp"):
        print()
        print(color("  ┌─ OCSP RESPONDER", C.YELLOW + C.BOLD))
        for url in info["ocsp"]:
            print(f"    {color(url, C.DIM)}")

    print()
    print(SEP2)

    if not host_arg:
        if _ask("Save report? (y/n)", "y").lower() == "y":
            _save_report(target, port, info, fps, proto, cipher, score, label)
        pause()


# ═══════════════════════════════════════════════════════════════
#  ACTION 2 — INSPECT CERT FILE
# ═══════════════════════════════════════════════════════════════

def action_file():
    show_banner()
    print(color("  ┌─ INSPECT CERTIFICATE FILE", C.YELLOW + C.BOLD))
    print()
    _info("Parse a PEM or DER certificate file.")
    print()

    path = _ask("Certificate file", "server.crt")
    try:
        raw = Path(path).read_bytes()
    except Exception as e:
        _err(str(e)); pause(); return

    try:
        ders = _load_all_pem_certs(raw) if b"-----BEGIN" in raw else [raw]
    except Exception as e:
        _err(f"Load error: {e}"); pause(); return

    if not ders:
        _err("Could not decode certificate."); pause(); return

    if len(ders) > 1:
        _info(f"Bundle contains {len(ders)} certificate(s)")

    info = {}
    fps = {}
    for idx, cert_der in enumerate(ders):
        fps = _fingerprint(cert_der)
        info = {}
        if HAVE_CRYPTO:
            try:
                info = _parse_cert_crypto(cert_der)
            except Exception as e:
                _err(f"Parse error on cert [{idx}]: {e}")
                continue
        elif idx == 0:
            _warn("Install cryptography for full parsing.")
            _warn("pip install cryptography")

        print()
        print(SEP2)
        title = f"CERTIFICATE [{idx}]" if len(ders) > 1 else "CERTIFICATE FILE DETAILS"
        print(color(f"  ┌─ {title}", C.YELLOW + C.BOLD))
        print()
        _hit("File",   Path(path).name)
        _hit("Size",   f"{len(raw):,} bytes" if idx == 0 else f"{len(cert_der):,} DER bytes")
        _hit("Format", "PEM" if b"-----BEGIN" in raw else "DER")
        _print_cert_summary(info, fps)

        if info:
            score, label, score_col, issues = _cert_score(info)
            print()
            print(color("  ┌─ SECURITY SCORE", C.YELLOW + C.BOLD))
            _print_score(score, label, score_col, issues)

    print()
    print(SEP2)
    if _ask("Save report? (y/n)", "y").lower() == "y":
        _save_report(Path(path).name, 0, info, fps, "", None, 0, "")
    pause()


# ═══════════════════════════════════════════════════════════════
#  ACTION 3 — CHAIN INSPECTION
# ═══════════════════════════════════════════════════════════════

def action_chain():
    show_banner()
    print(color("  ┌─ CERTIFICATE CHAIN INSPECTION", C.YELLOW + C.BOLD))
    print()

    host = _ask("Host", "example.com")
    try:
        port = int(_ask("Port", "443"))
    except ValueError:
        port = 443

    _info(f"Fetching chain from {host}:{port} …")

    try:
        cert_der, cert_dict, proto, cipher = _fetch_live_cert(host, port)
    except Exception as e:
        _err(str(e)); pause(); return

    fps  = _fingerprint(cert_der)
    info = _parse_cert_dict(cert_dict)
    if HAVE_CRYPTO:
        info.update(_parse_cert_crypto(cert_der))

    print()
    print(SEP2)
    print(color("  ┌─ LEAF CERTIFICATE", C.YELLOW + C.BOLD))
    _print_cert_summary(info, fps, proto, cipher)

    # Full chain
    print()
    print(color("  ┌─ FULL CERTIFICATE CHAIN", C.YELLOW + C.BOLD))
    chain_ders = _fetch_chain(host, port)
    if chain_ders and HAVE_CRYPTO:
        chain_len = len(chain_ders)
        for i, cder in enumerate(chain_ders):
            try:
                ci   = _parse_cert_crypto(cder)
                cn   = ci.get("subject_cn", "?")
                ica  = ci.get("issuer_cn",  "?")
                days = ci.get("days_left", "?")
                # Role: index 0 = LEAF, last index = ROOT (if is_ca), else INTERMEDIATE
                if i == 0:
                    role = color("LEAF", C.GREEN)
                elif i == chain_len - 1 and ci.get("is_ca"):
                    role = color("ROOT", C.MAGENTA)
                else:
                    role = color("INTERMEDIATE", C.YELLOW)
                print(f"\n  {color(f'[{i}]', C.CYAN)}  {role}  {color(cn, C.WHITE)}")
                _hit("  Issued by", ica, C.DIM)
                _hit("  Days left", days,
                     _expiry_color(days) if isinstance(days, int) else C.DIM)
            except Exception:
                print(f"  [{i}] {color('(parse error)', C.RED)}")
    elif not HAVE_CRYPTO:
        _warn("Install cryptography for full chain details.")
    else:
        _warn("Could not retrieve chain (may need Python 3.10+).")

    # TLS session ratings
    print()
    print(color("  ┌─ TLS SESSION", C.YELLOW + C.BOLD))
    tls_ratings = {
        "TLSv1.3": ("MODERN",     C.GREEN + C.BOLD),
        "TLSv1.2": ("ACCEPTABLE", C.GREEN),
        "TLSv1.1": ("DEPRECATED", C.ORANGE),
        "TLSv1.0": ("INSECURE",   C.RED),
        "SSLv3":   ("BROKEN",     C.RED + C.BOLD),
        "SSLv2":   ("BROKEN",     C.RED + C.BOLD),
    }
    _hit("Protocol", proto,
         C.GREEN if "1.3" in proto else C.YELLOW if "1.2" in proto else C.RED)
    _hit("Cipher",   cipher[0] if cipher else "?")
    _hit("Key bits", cipher[2] if cipher else 0,
         C.GREEN if cipher and cipher[2] >= 128 else C.RED)

    print()
    print(color("  ┌─ TLS RATINGS", C.YELLOW + C.BOLD))
    for ver, (rating, col) in tls_ratings.items():
        active = ver in (proto or "")
        marker = color(" ◄ ACTIVE", C.CYAN) if active else ""
        print(f"  {color(ver, col):<12}  {color(rating, col)}{marker}")

    print()
    print(SEP2)
    pause()


# ═══════════════════════════════════════════════════════════════
#  ACTION 4 — EXPIRY MONITOR  (concurrent)
# ═══════════════════════════════════════════════════════════════

def _check_one_expiry(host_entry: str, warn_days: int) -> dict:
    host = host_entry
    port = 443
    if ":" in host_entry:
        h, p = host_entry.rsplit(":", 1)
        try:
            host, port = h, int(p)
        except ValueError:
            pass
    try:
        cert_der, cert_dict, _, _ = _fetch_live_cert(host, port, timeout=6)
        info = _parse_cert_dict(cert_dict)
        if HAVE_CRYPTO:
            info.update(_parse_cert_crypto(cert_der))

        days = info.get("days_left")
        if days is None:
            try:
                na_dt = datetime.datetime.strptime(
                    info.get("not_after", ""), "%b %d %H:%M:%S %Y %Z")
                days = _days_until(na_dt)
            except Exception:
                days = 999

        na     = info.get("not_after", "?")
        status = ("expired"  if days < 0
                  else "warning" if days < warn_days
                  else "ok")
        return {"host": host, "days": days,
                "not_after": str(na)[:22], "status": status}
    except Exception as e:
        return {"host": host, "days": None,
                "not_after": "", "status": "error", "error": str(e)[:40]}


def action_expiry():
    show_banner()
    print(color("  ┌─ CERTIFICATE EXPIRY MONITOR", C.YELLOW + C.BOLD))
    print()
    _info("Check expiry for multiple hosts at once.")
    _info("File format: one host[:port] per line.")
    print()

    print(f"  {color('[1]', C.GREEN)} Enter hosts manually")
    print(f"  {color('[2]', C.GREEN)} Load from file")
    mc = _ask("Source", "1")

    hosts = []
    if mc == "2":
        path = _ask("Hosts file", "hosts.txt")
        try:
            hosts = [l.strip()
                     for l in Path(path).read_text(encoding="utf-8").splitlines()
                     if l.strip() and not l.startswith("#")]
        except Exception as e:
            _err(str(e)); pause(); return
    else:
        raw   = _ask("Hosts (comma-separated)", "example.com,google.com")
        hosts = [h.strip() for h in raw.split(",") if h.strip()]

    if not hosts:
        _err("No hosts."); pause(); return

    try:
        warn_days = int(_ask("Warn if expiring within (days)", "30"))
    except ValueError:
        warn_days = 30

    try:
        workers = min(int(_ask("Concurrent threads", "10")), 30)
    except ValueError:
        workers = 10

    print()
    _info(f"Scanning {len(hosts)} host(s) with {workers} threads …")
    print(SEP2)
    print(color("  ┌─ EXPIRY RESULTS", C.YELLOW + C.BOLD))
    print()
    print(f"  {'HOST':<30}  {'DAYS':>6}  {'EXPIRY DATE':<22}  STATUS")
    print(color("  " + "─" * 68, C.DIM))

    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futures = {ex.submit(_check_one_expiry, h, warn_days): h for h in hosts}
        for fut in concurrent.futures.as_completed(futures):
            r      = fut.result()
            results.append(r)
            days   = r.get("days")
            status = r.get("status", "error")
            col    = (_expiry_color(days) if isinstance(days, int) else C.DIM)

            if status == "expired":
                s_lbl = color("EXPIRED!", C.RED + C.BOLD)
            elif status == "warning":
                s_lbl = color("EXPIRING SOON", C.ORANGE)
            elif status == "ok":
                s_lbl = color("OK", C.GREEN)
            else:
                s_lbl = color(r.get("error", "error")[:25], C.DIM)

            days_str  = str(days) if days is not None else "N/A"
            host_col  = color(r["host"], C.WHITE)
            days_col  = color(days_str, col)
            expiry_col = color(r.get("not_after", "")[:22], C.DIM)

            # Use _pad() so ANSI codes don't break column alignment
            print(f"  {_pad(host_col, 30)}  "
                  f"{_pad(days_col, 6)}  "
                  f"{_pad(expiry_col, 22)}  "
                  f"{s_lbl}")

    print()
    ok_n   = sum(1 for r in results if r.get("status") == "ok")
    warn_n = sum(1 for r in results if r.get("status") in ("warning", "expired"))
    err_n  = sum(1 for r in results if r.get("status") == "error")
    print(SEP2)
    _hit("Total checked",   len(results))
    _hit("OK",              ok_n,  C.GREEN)
    _hit("Warning/Expired", warn_n, C.RED if warn_n else C.GREEN)
    _hit("Errors",          err_n,  C.ORANGE if err_n else C.DIM)
    print(SEP2)

    if _ask("Save report? (y/n)", "y").lower() == "y":
        fmt = _ask("Format: [1] JSON  [2] CSV  [3] Both", "3")
        OUTPUT_DIR.mkdir(exist_ok=True)
        stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d_%H%M%S")
        if fmt in ("1", "3"):
            out = OUTPUT_DIR / f"ocert_expiry_{stamp}.json"
            out.write_text(
                json.dumps({
                    "tool":      TOOL,
                    "ts":        datetime.datetime.now(datetime.timezone.utc).isoformat(),
                    "warn_days": warn_days,
                    "results":   results,
                }, indent=2),
                encoding="utf-8")
            _ok(f"JSON saved → {out}")
        if fmt in ("2", "3"):
            _save_expiry_csv(results)

    pause()


# ═══════════════════════════════════════════════════════════════
#  ACTION 5 — FINGERPRINT VERIFY
# ═══════════════════════════════════════════════════════════════

def action_fingerprint():
    show_banner()
    print(color("  ┌─ FINGERPRINT VERIFICATION", C.YELLOW + C.BOLD))
    print()
    _info("Verify a certificate fingerprint against a known/trusted value.")
    print()

    target  = _ask("Host or cert file", "example.com")
    is_file = Path(target).exists()

    if is_file:
        try:
            cert_der = _load_cert_file(target)
        except Exception as e:
            _err(str(e)); pause(); return
    else:
        try:
            port = int(_ask("Port", "443"))
        except ValueError:
            port = 443
        _info(f"Fetching cert from {target}:{port} …")
        try:
            cert_der, _, _, _ = _fetch_live_cert(target, port)
        except Exception as e:
            _err(str(e)); pause(); return

    fps = _fingerprint(cert_der)

    print()
    print(color("  ┌─ COMPUTED FINGERPRINTS", C.YELLOW + C.BOLD))
    for algo, fp in fps.items():
        fp_col = ":".join(fp[i:i+2].upper() for i in range(0, len(fp), 2))
        print(f"\n  {color(algo, C.WHITE)}")
        print(f"    {color(fp_col, C.CYAN)}")

    print()
    expected = _ask("Expected fingerprint (hex, no colons)", "")
    if not expected:
        pause(); return

    expected = expected.strip().replace(":", "").replace(" ", "").lower()
    matched  = next((algo for algo, fp in fps.items()
                      if fp.lower() == expected), None)

    print()
    print(SEP2)
    if matched:
        print(f"\n  {color('████████████████████████', C.GREEN)}")
        print(f"  {color('  ✔  FINGERPRINT VERIFIED', C.GREEN + C.BOLD)}")
        print(f"  {color(f'  Matched: {matched}', C.GREEN)}")
        print(f"  {color('████████████████████████', C.GREEN)}\n")
    else:
        print(f"\n  {color('████████████████████████', C.RED)}")
        print(f"  {color('  ✘  FINGERPRINT MISMATCH', C.RED + C.BOLD)}")
        print(f"  {color('  Certificate may be spoofed!', C.RED)}")
        print(f"  {color('████████████████████████', C.RED)}\n")
    print(SEP2)
    pause()


# ═══════════════════════════════════════════════════════════════
#  ACTION 6 — CSR INSPECTION
# ═══════════════════════════════════════════════════════════════

def action_csr():
    show_banner()
    print(color("  ┌─ CSR INSPECTION", C.YELLOW + C.BOLD))
    print()
    _info("Parse and inspect a Certificate Signing Request (.csr / .pem).")
    print()

    if not HAVE_CRYPTO:
        _err("cryptography library required.  pip install cryptography")
        pause(); return

    path = _ask("CSR file", "request.csr")
    try:
        raw = Path(path).read_bytes()
    except Exception as e:
        _err(str(e)); pause(); return

    try:
        if b"-----BEGIN" in raw:
            csr = x509.load_pem_x509_csr(raw, default_backend())
        else:
            csr = x509.load_der_x509_csr(raw, default_backend())
    except Exception as e:
        _err(f"CSR parse error: {e}"); pause(); return

    def _nf(name, oid):
        try:    return name.get_attributes_for_oid(oid)[0].value
        except Exception: return ""

    print()
    print(SEP2)
    print(color("  ┌─ CSR DETAILS", C.YELLOW + C.BOLD))
    print()
    _hit("File",   Path(path).name)
    _hit("Size",   f"{len(raw):,} bytes")
    _hit("Format", "PEM" if b"-----BEGIN" in raw else "DER")
    _hit("Signature valid",
         color("Yes", C.GREEN) if csr.is_signature_valid else color("No", C.RED), "")

    print()
    print(color("  ┌─ SUBJECT", C.YELLOW + C.BOLD))
    for label, oid in [
        ("Common Name",   NameOID.COMMON_NAME),
        ("Organization",  NameOID.ORGANIZATION_NAME),
        ("Org Unit",      NameOID.ORGANIZATIONAL_UNIT_NAME),
        ("Country",       NameOID.COUNTRY_NAME),
        ("State",         NameOID.STATE_OR_PROVINCE_NAME),
        ("Locality",      NameOID.LOCALITY_NAME),
        ("Email",         NameOID.EMAIL_ADDRESS),
    ]:
        val = _nf(csr.subject, oid)
        if val:
            _hit(label, val)

    # Key info
    pub = csr.public_key()
    print()
    print(color("  ┌─ PUBLIC KEY", C.YELLOW + C.BOLD))
    if isinstance(pub, rsa.RSAPublicKey):
        kb     = pub.key_size
        kb_col = C.GREEN if kb >= 2048 else C.RED
        _hit("Algorithm", f"RSA  {kb}-bit", kb_col)
        if kb < 2048:
            _warn(f"RSA {kb}-bit is considered weak!")
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        kb     = pub.key_size
        kb_col = C.GREEN if kb >= 256 else C.RED
        _hit("Algorithm", f"EC  {kb}-bit  ({pub.curve.name})", kb_col)
    elif isinstance(pub, dsa.DSAPublicKey):
        _hit("Algorithm", f"DSA  {pub.key_size}-bit", C.YELLOW)
    else:
        _hit("Algorithm", "Unknown", C.DIM)

    # SANs in CSR (via extensions)
    try:
        san_ext = None
        for ext in csr.extensions:
            if ext.oid == ExtensionOID.SUBJECT_ALTERNATIVE_NAME:
                san_ext = ext
                break
        if san_ext:
            dns_names = san_ext.value.get_values_for_type(x509.DNSName)
            print()
            print(color(f"  ┌─ SUBJECT ALT NAMES ({len(dns_names)})", C.YELLOW + C.BOLD))
            for n in dns_names:
                print(f"    {color(str(n), C.CYAN)}")
    except Exception:
        pass

    # Signature algorithm
    try:
        sig     = csr.signature_hash_algorithm.name
        sig_col = C.RED if "md5" in sig or "sha1" in sig else C.GREEN
        print()
        _hit("Signature Algo", sig, sig_col)
        if "md5"  in sig: _warn("MD5 signature — insecure!")
        if "sha1" in sig: _warn("SHA-1 signature — deprecated!")
    except Exception:
        pass

    print()
    print(SEP2)

    # Export as PEM text
    if _ask("Show PEM text? (y/n)", "n").lower() == "y":
        pem = csr.public_bytes(serialization.Encoding.PEM).decode()
        print()
        print(color(pem, C.DIM))

    pause()


# ═══════════════════════════════════════════════════════════════
#  ACTION 7 — OCSP REVOCATION CHECK
# ═══════════════════════════════════════════════════════════════

def action_ocsp():
    show_banner()
    print(color("  ┌─ OCSP REVOCATION CHECK", C.YELLOW + C.BOLD))
    print()
    _info("Query the OCSP responder and check if a certificate is revoked.")
    print()

    if not HAVE_CRYPTO:
        _err("cryptography library required.  pip install cryptography")
        pause(); return

    host = _ask("Host", "example.com")
    try:
        port = int(_ask("Port", "443"))
    except ValueError:
        port = 443

    _info(f"Fetching certificate chain from {host}:{port} …")

    chain_ders = _fetch_chain(host, port)
    if len(chain_ders) < 2:
        _warn("Could not retrieve full chain (need leaf + issuer).")
        _warn("Trying single cert — result may be limited.")
        if not chain_ders:
            try:
                cert_der, _, _, _ = _fetch_live_cert(host, port)
                chain_ders = [cert_der]
            except Exception as e:
                _err(str(e)); pause(); return

    cert_der   = chain_ders[0]
    issuer_der = chain_ders[1] if len(chain_ders) > 1 else chain_ders[0]

    # Parse cert to get OCSP URL
    cert_info = _parse_cert_crypto(cert_der)
    ocsp_urls = cert_info.get("ocsp", [])

    if not ocsp_urls:
        _warn("No OCSP URL found in certificate.")
        ocsp_url = _ask("Enter OCSP URL manually", "")
        if not ocsp_url:
            pause(); return
        ocsp_urls = [ocsp_url]

    _info(f"Querying OCSP: {ocsp_urls[0]}")
    result = _check_ocsp(cert_der, issuer_der, ocsp_urls[0])

    print()
    print(SEP2)
    print(color("  ┌─ OCSP RESULT", C.YELLOW + C.BOLD))
    print()

    status = result.get("status", "")
    if status == "GOOD":
        print(f"\n  {color('████████████████████████████', C.GREEN)}")
        print(f"  {color('  ✔  CERTIFICATE IS VALID (GOOD)', C.GREEN + C.BOLD)}")
        print(f"  {color('████████████████████████████', C.GREEN)}\n")
    elif status == "REVOKED":
        print(f"\n  {color('████████████████████████████', C.RED)}")
        print(f"  {color('  ✘  CERTIFICATE IS REVOKED!', C.RED + C.BOLD)}")
        print(f"  {color('████████████████████████████', C.RED)}\n")
        _hit("Revocation reason", result.get("reason",     ""), C.RED)
        _hit("Revoked at",        result.get("revoked_at", ""), C.RED)
    else:
        _warn(f"Status: {status}")

    _hit("OCSP URL", ocsp_urls[0], C.DIM)

    print()
    print(SEP2)
    pause()


# ═══════════════════════════════════════════════════════════════
#  ACTION 8 — EXPORT CERTIFICATE
# ═══════════════════════════════════════════════════════════════

def action_export():
    show_banner()
    print(color("  ┌─ EXPORT CERTIFICATE", C.YELLOW + C.BOLD))
    print()
    _info("Fetch a live certificate and save it to disk.")
    print()

    host = _ask("Host", "example.com")
    try:
        port = int(_ask("Port", "443"))
    except ValueError:
        port = 443

    _info(f"Fetching from {host}:{port} …")
    try:
        cert_der, _, _, _ = _fetch_live_cert(host, port)
    except Exception as e:
        _err(f"Connection failed: {e}"); pause(); return

    fmt = _ask("Format: [1] PEM  [2] DER  [3] Full chain PEM", "1")
    OUTPUT_DIR.mkdir(exist_ok=True)
    safe = host.replace(".", "_")

    if fmt == "3":
        chain = _fetch_chain(host, port) or [cert_der]
        out = OUTPUT_DIR / f"{safe}_chain.pem"
        parts = []
        for cder in chain:
            if HAVE_CRYPTO:
                cert = x509.load_der_x509_certificate(cder, default_backend())
                parts.append(cert.public_bytes(serialization.Encoding.PEM).decode())
            else:
                b64 = base64.b64encode(cder).decode()
                body = "\n".join(b64[i:i+64] for i in range(0, len(b64), 64))
                parts.append(
                    f"-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n")
        out.write_text("".join(parts), encoding="utf-8")
        _ok(f"Chain ({len(chain)} certs) exported → {out}")
    else:
        ext = ".pem" if fmt == "1" else ".der"
        out = OUTPUT_DIR / f"{safe}{ext}"
        if fmt == "1":
            if HAVE_CRYPTO:
                cert = x509.load_der_x509_certificate(cert_der, default_backend())
                out.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
            else:
                b64  = base64.b64encode(cert_der).decode()
                body = "\n".join(b64[i:i+64] for i in range(0, len(b64), 64))
                out.write_text(
                    f"-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n",
                    encoding="utf-8")
        else:
            out.write_bytes(cert_der)
        _ok(f"Certificate exported → {out}")

    # Show fingerprints
    fps = _fingerprint(cert_der)
    print()
    print(color("  ┌─ FINGERPRINTS", C.YELLOW + C.BOLD))
    for algo, fp in fps.items():
        grp = ":".join(fp[i:i+2].upper() for i in range(0, len(fp), 2))
        _hit(algo, grp[:56], C.DIM)

    print()
    print(SEP2)
    pause()



# ═══════════════════════════════════════════════════════════════
#  ACTION 9 — SPKI PIN GENERATOR  (NEW)
# ═══════════════════════════════════════════════════════════════

def action_pins():
    show_banner()
    print(color("  ┌─ SPKI PIN GENERATOR (RFC 7469)", C.YELLOW + C.BOLD))
    print()
    _info("Generate pin-sha256 values for certificate/public-key pinning.")
    print()

    if not HAVE_CRYPTO:
        _err("cryptography library required.  pip install cryptography")
        pause(); return

    target = _ask("Host or cert file", "example.com")
    ders = []

    if Path(target).exists():
        try:
            raw = Path(target).read_bytes()
            ders = _load_all_pem_certs(raw) if b"-----BEGIN" in raw else [raw]
        except Exception as e:
            _err(str(e)); pause(); return
    else:
        try:
            port = int(_ask("Port", "443"))
        except ValueError:
            port = 443
        _info(f"Fetching chain from {target}:{port} …")
        ders = _fetch_chain(target, port)
        if not ders:
            try:
                cert_der, _, _, _ = _fetch_live_cert(target, port)
                ders = [cert_der]
            except Exception as e:
                _err(str(e)); pause(); return

    print()
    print(SEP2)
    print(color("  ┌─ PIN-SHA256 VALUES", C.YELLOW + C.BOLD))
    print()

    pins = []
    for i, der in enumerate(ders):
        try:
            info = _parse_cert_crypto(der)
            pin  = info.get("spki_pin_sha256") or _spki_pin(der)
            cn   = info.get("subject_cn", f"cert[{i}]")
            role = "LEAF" if i == 0 else ("ROOT/CA" if info.get("is_ca") else "INTERMEDIATE")
            print(f"  {color(f'[{i}]', C.CYAN)}  {color(role, C.YELLOW)}  {color(cn, C.WHITE)}")
            _hit("  pin-sha256", pin, C.GREEN)
            _hit("  Key", f"{info.get('key_type','?')} {info.get('key_bits','?')}-bit", C.DIM)
            pins.append({"index": i, "cn": cn, "role": role, "pin_sha256": pin})
            print()
        except Exception as e:
            _err(f"[{i}] {e}")

    if len(pins) >= 2:
        print(color("  ┌─ SUGGESTED BACKUP PIN", C.YELLOW + C.BOLD))
        _info("Pin leaf + one intermediate for rotation resilience:")
        print(f'    pin-sha256="{pins[0]["pin_sha256"]}";')
        print(f'    pin-sha256="{pins[1]["pin_sha256"]}";')
        print()

    if pins:
        print(color("  ┌─ HEADER EXAMPLE", C.YELLOW + C.BOLD))
        print(f'    Public-Key-Pins: pin-sha256="{pins[0]["pin_sha256"]}"; '
              f'max-age=5184000; includeSubDomains')
        print()

    print(SEP2)
    if _ask("Save pins JSON? (y/n)", "y").lower() == "y":
        OUTPUT_DIR.mkdir(exist_ok=True)
        stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d_%H%M%S")
        safe = "".join(c if c.isalnum() or c in "-._" else "_" for c in str(target))
        out = OUTPUT_DIR / f"ocert_pins_{safe}_{stamp}.json"
        out.write_text(json.dumps({
            "tool": TOOL, "version": VERSION, "target": target, "pins": pins
        }, indent=2), encoding="utf-8")
        _ok(f"Saved → {out}")
    pause()


# ═══════════════════════════════════════════════════════════════
#  ACTION 10 — CERTIFICATE COMPARE  (NEW)
# ═══════════════════════════════════════════════════════════════

def action_compare():
    show_banner()
    print(color("  ┌─ CERTIFICATE COMPARE", C.YELLOW + C.BOLD))
    print()
    _info("Compare two certificates (host vs host, file vs file, or host vs file).")
    print()

    def _resolve(label):
        src = _ask(f"{label} — host or cert file", "")
        if not src:
            return None, None, None
        if Path(src).exists():
            try:
                der = _load_cert_file(src)
                info = _parse_cert_crypto(der) if HAVE_CRYPTO else {}
                return der, info, src
            except Exception as e:
                _err(str(e)); return None, None, None
        try:
            port = int(_ask(f"{label} port", "443"))
        except ValueError:
            port = 443
        try:
            der, d, _, _ = _fetch_live_cert(src, port)
            info = _parse_cert_dict(d)
            if HAVE_CRYPTO:
                info.update(_parse_cert_crypto(der))
            return der, info, f"{src}:{port}"
        except Exception as e:
            _err(str(e)); return None, None, None

    der_a, info_a, label_a = _resolve("A")
    if der_a is None:
        pause(); return
    der_b, info_b, label_b = _resolve("B")
    if der_b is None:
        pause(); return

    fps_a = _fingerprint(der_a)
    fps_b = _fingerprint(der_b)

    print()
    print(SEP2)
    print(color("  ┌─ COMPARISON", C.YELLOW + C.BOLD))
    print()
    _hit("A", label_a, C.CYAN)
    _hit("B", label_b, C.CYAN)
    print()

    same_fp = fps_a["SHA-256"] == fps_b["SHA-256"]
    if same_fp:
        _ok("Certificates are IDENTICAL (same SHA-256)")
    else:
        _warn("Certificates DIFFER")

    fields = [
        ("Common Name", "subject_cn"),
        ("Issuer CN",   "issuer_cn"),
        ("Serial",      "serial"),
        ("Not Before",  "not_before"),
        ("Not After",   "not_after"),
        ("Key Type",    "key_type"),
        ("Key Bits",    "key_bits"),
        ("Sig Algo",    "sig_algo"),
        ("Self-signed", "self_signed"),
        ("SPKI Pin",    "spki_pin_sha256"),
    ]
    print()
    for label, key in fields:
        va = str(info_a.get(key, "?"))[:28]
        vb = str(info_b.get(key, "?"))[:28]
        mark = color("=", C.GREEN) if va == vb else color("≠", C.RED)
        print(f"  {label:<22}  {color(va, C.CYAN):<30}  {color(vb, C.MAGENTA):<30}  {mark}")

    sans_a = set(str(s) for s in info_a.get("san_dns", info_a.get("san", [])))
    sans_b = set(str(s) for s in info_b.get("san_dns", info_b.get("san", [])))
    print()
    print(color("  ┌─ SAN DIFF", C.YELLOW + C.BOLD))
    _hit("Shared SANs", len(sans_a & sans_b), C.GREEN)
    only_a = sorted(sans_a - sans_b)
    only_b = sorted(sans_b - sans_a)
    if only_a:
        _hit("Only in A", ", ".join(only_a[:6]), C.CYAN)
    if only_b:
        _hit("Only in B", ", ".join(only_b[:6]), C.MAGENTA)
    if not only_a and not only_b and sans_a:
        _ok("SANs are identical")

    print()
    print(color("  ┌─ FINGERPRINTS", C.YELLOW + C.BOLD))
    for algo in ("SHA-256", "SHA-1"):
        mark = color("MATCH", C.GREEN) if fps_a[algo] == fps_b[algo] else color("DIFF", C.RED)
        _hit(f"{algo} A", fps_a[algo][:40] + "…", C.DIM)
        _hit(f"{algo} B", fps_b[algo][:40] + "…", C.DIM)
        _hit("Status", mark, "")

    print()
    print(SEP2)
    pause()


# ═══════════════════════════════════════════════════════════════
#  ACTION 11 — PEM/DER CONVERT & BUNDLE SPLIT  (NEW)
# ═══════════════════════════════════════════════════════════════

def action_convert():
    show_banner()
    print(color("  ┌─ PEM ↔ DER CONVERT & BUNDLE SPLIT", C.YELLOW + C.BOLD))
    print()
    _info("Convert certificate formats, split bundles, or extract the public key.")
    print()

    path = _ask("Certificate file", "server.crt")
    try:
        raw = Path(path).read_bytes()
    except Exception as e:
        _err(str(e)); pause(); return

    is_pem = b"-----BEGIN" in raw
    _hit("Detected format", "PEM" if is_pem else "DER")
    _hit("Size", f"{len(raw):,} bytes")

    print()
    print(f"  {color('[1]', C.GREEN)} Convert to PEM")
    print(f"  {color('[2]', C.GREEN)} Convert to DER")
    print(f"  {color('[3]', C.GREEN)} Split PEM bundle into individual certs")
    print(f"  {color('[4]', C.GREEN)} Extract public key (PEM)")
    mc = _ask("Action", "1")

    OUTPUT_DIR.mkdir(exist_ok=True)
    stem = Path(path).stem

    try:
        if mc == "1":
            ders = _load_all_pem_certs(raw) if is_pem else [raw]
            der = ders[0]
            out = OUTPUT_DIR / f"{stem}.pem"
            if HAVE_CRYPTO:
                cert = x509.load_der_x509_certificate(der, default_backend())
                out.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
            else:
                b64 = base64.b64encode(der).decode()
                body = "\n".join(b64[i:i+64] for i in range(0, len(b64), 64))
                out.write_text(
                    f"-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n",
                    encoding="utf-8")
            _ok(f"PEM → {out}")

        elif mc == "2":
            der = _load_cert_file(path)
            out = OUTPUT_DIR / f"{stem}.der"
            out.write_bytes(der)
            _ok(f"DER → {out}")

        elif mc == "3":
            ders = _load_all_pem_certs(raw) if is_pem else [raw]
            if not ders:
                _err("No certificates found.")
            else:
                _info(f"Splitting {len(ders)} certificate(s)…")
                for i, der in enumerate(ders):
                    out = OUTPUT_DIR / f"{stem}_{i}.pem"
                    if HAVE_CRYPTO:
                        cert = x509.load_der_x509_certificate(der, default_backend())
                        cn = _parse_cert_crypto(der).get("subject_cn", f"cert{i}")
                        safe_cn = "".join(c if c.isalnum() or c in "-._" else "_" for c in cn)[:40]
                        out = OUTPUT_DIR / f"{stem}_{i}_{safe_cn}.pem"
                        out.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
                    else:
                        b64 = base64.b64encode(der).decode()
                        body = "\n".join(b64[j:j+64] for j in range(0, len(b64), 64))
                        out.write_text(
                            f"-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n",
                            encoding="utf-8")
                    _ok(f"[{i}] → {out}")

        elif mc == "4":
            if not HAVE_CRYPTO:
                _err("cryptography required for public key extract.")
            else:
                der = _load_cert_file(path)
                cert = x509.load_der_x509_certificate(der, default_backend())
                pem = cert.public_key().public_bytes(
                    serialization.Encoding.PEM,
                    serialization.PublicFormat.SubjectPublicKeyInfo,
                )
                out = OUTPUT_DIR / f"{stem}_pubkey.pem"
                out.write_bytes(pem)
                _ok(f"Public key → {out}")
                pin = _spki_pin(der)
                if pin:
                    _hit("SPKI pin-sha256", pin, C.GREEN)
        else:
            _warn("Invalid choice.")
    except Exception as e:
        _err(str(e))

    print()
    print(SEP2)
    pause()


# ═══════════════════════════════════════════════════════════════
#  HELP
# ═══════════════════════════════════════════════════════════════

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


# ═══════════════════════════════════════════════════════════════
#  MAIN MENU
# ═══════════════════════════════════════════════════════════════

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
            print(color(f"\n  [✔] OCert closed.  {DEV}  ·  {SITE}\n", C.CYAN))
            sys.exit(0)
        else:
            _warn("Invalid choice.")
            time.sleep(0.6)


