<h1 align="center">🦉 OCertX</h1>

<p align="center"><b>X.509 Certificate Inspector</b><br/>
live TLS · chain inspection · expiry · fingerprints · OCSP · SPKI pins</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OCipher-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python%203-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20(optional%20cryptography)-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OCertX/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Inspect only hosts and certificates you own or have explicit written permission to examine. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OCertX is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OCertX is an X.509 certificate inspector for PKI and TLS work. It parses
certificates from PEM/DER files or live SSL/TLS connections, inspects chains,
expiry, fingerprints and hostname matches, decodes CSRs, checks OCSP revocation
and generates RFC 7469 SPKI pins. Certificates can be compared, converted,
bundle-split and exported as JSON or CSV. Core features run on the standard
library; install `cryptography` for full field parsing.

---

## 💭 Why I built this

I needed one place to look at a live certificate or a PEM on disk and actually
see the chain, the dates, the key type, the pin and whether the name matches —
without opening a browser or a pile of openssl commands. Expiry checks across
a list of hosts, OCSP, and a simple security score are what I use on
engagements, so they are all in the same tool.

---

## ✨ Features

- Live TLS inspection and full certificate-chain analysis
- Parse PEM / DER files and bundles
- Concurrent expiry monitoring
- Fingerprint verification against a trusted value
- CSR inspection
- OCSP revocation checks
- RFC 7469 `pin-sha256` (SPKI) generation
- Compare two hosts or certificate files
- PEM ↔ DER convert and bundle split
- Security score (key type, hash, expiry, TLS version)
- JSON / CSV export under `ocert_output/`

---

## ⚙️ Requirements

- **Linux**
- Python 3.8+ (standard library for core features)
- Optional: `pip install cryptography` for full X.509 field parsing

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OCertX` from the
[v1.0 release](https://github.com/owlsecx/OCertX/releases/tag/v1.0):

```bash
chmod +x OCertX
./OCertX --help
```

**From source:**

```bash
git clone https://github.com/owlsecx/OCertX.git
cd OCertX
python3 -m ocertx --help
```

---

## 🚀 Usage

```bash
OCertX                            # interactive menu
OCertX --host example.com
OCertX --host example.com --port 8443
OCertX --file server.pem
OCertX --pins server.pem
OCertX --version
```

`--help` lists every option.

---

## 🗂️ Project layout

```
LICENSE
README.md
pyproject.toml
.gitignore
ocertx/__init__.py
ocertx/__main__.py
ocertx/actions.py
ocertx/certs.py
ocertx/cli.py
ocertx/display.py
ocertx/live.py
ocertx/ocsp.py
ocertx/reports.py
ocertx/ui.py
```

---

## 🔍 Transparency

OCertX is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** Verify it
yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback

Found a bug or have an idea? Open an
[issue](https://github.com/owlsecx/OCertX/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

OCertX is part of the **OwlSec Toolkit**: 275+ original security and privacy tools,
shipped in [Owl OS](https://github.com/owlsecx/owl-os).

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0](LICENSE).
