from .ocsp import *  # noqa: F401,F403
from . import ocsp as _ocsp
globals().update({k: v for k, v in vars(_ocsp).items() if not k.startswith("__")})

# ═══════════════════════════════════════════════════════════════
#  SAVE HELPERS
# ═══════════════════════════════════════════════════════════════

def _save_report(host, port, info, fps,
                  proto, cipher, score, label):
    OUTPUT_DIR.mkdir(exist_ok=True)
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d_%H%M%S")
    safe_host = "".join(c if c.isalnum() or c in "-._" else "_" for c in str(host))
    out   = OUTPUT_DIR / f"ocert_{safe_host}_{stamp}.json"
    data  = {
        "tool":         TOOL,
        "version":      VERSION,
        "ts":           datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "host":         host,
        "port":         port,
        "tls_protocol": proto,
        "cipher":       cipher[0] if cipher else "",
        "score":        score,
        "rating":       label,
        "fingerprints": fps,
        "certificate":  info,
    }
    out.write_text(
        json.dumps(data, indent=2, default=str),
        encoding="utf-8")
    _ok(f"JSON saved → {out}")
    return out


def _save_expiry_csv(results: list) -> Path:
    OUTPUT_DIR.mkdir(exist_ok=True)
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d_%H%M%S")
    out   = OUTPUT_DIR / f"ocert_expiry_{stamp}.csv"
    with open(out, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["host", "days", "not_after", "status", "error"])
        w.writeheader()
        for r in results:
            w.writerow({k: r.get(k, "") for k in w.fieldnames})
    _ok(f"CSV saved → {out}")
    return out


