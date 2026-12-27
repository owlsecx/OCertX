<h1 align="center">🦉 OCertX</h1>

<p align="center"><b>X.509 / TLS Certificate Inspector</b><br/>
live TLS host or local PEM/DER · chain & validity · key/signature algorithms · OCSP · SPKI pins</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-ORecon-0a0a0a?style=flat-square&labelColor=b30000" alt="Category ORecon"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/Deps-cryptography%20(optional)-0a0a0a?style=flat-square&labelColor=b30000" alt="Deps cryptography (optional)"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 2.0.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OCertX/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Inspect only hosts and certificates you own or are authorised to assess. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OCertX is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OCertX inspects X.509 certificates — from a live TLS endpoint or a local PEM/DER
file. It parses the chain, validity window, key and signature algorithms, SANs
and extensions, checks OCSP revocation, generates SPKI pins, and scores the
certificate's security posture.

---

## 💭 Why I built this

`openssl x509 -text` dumps everything and tells you nothing — you still have to
know which signature algorithm is weak, whether the validity is too long, if
it's self-signed, and compute SPKI pins yourself for pinning. I wanted one tool
that inspects a cert (live host or a file), reads the chain and extensions, does
the OCSP check, scores the posture and hands me the pin — in one command,
offline for local files. That is OCertX.

---

## ✨ Features

- **Live TLS fetch** (`--host`) or **local PEM/DER** (`--file`) inspection
- **Chain / validity / key & signature algorithm** parsing, SANs and extensions
- **OCSP revocation** check
- **SPKI pin** generation (`--pins`)
- Security **scoring** with issue breakdown; self-signed / weak-alg flags
- **Batch inspection** — `--batch DIR` scores every cert file in a folder into one
  table, with `--fail-on SCORE` as a CI gate (exit 2 if any cert scores below it)
- Interactive menu + non-interactive CLI
- Uses `cryptography` when available (richer parsing), degrades gracefully

---

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: no Python needed
- From source: Python 3.8+; optional [cryptography](https://pypi.org/project/cryptography/) for full certificate parsing, OCSP and SPKI pins

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OCertX` from the
[v2.0.0 release](https://github.com/owlsecx/OCertX/releases/tag/v2.0.0):

```bash
chmod +x OCertX
./OCertX --help
```

**From source:**

```bash
git clone https://github.com/owlsecx/OCertX.git
cd OCertX
python3 -m ocertx --help        # run in place
pip install .                  # or install the `OCertX` command
```

---

## 🚀 Usage

```bash
OCertX                                   # interactive menu
OCertX --host example.com --port 443
OCertX --file server.pem
OCertX --pins server.pem
OCertX --version            # print version and exit
```

`--help` lists every option.

---

## 🗂️ Project layout

A Python package (`ocertx/`):

```
LICENSE
README.md
pyproject.toml
.gitignore
OCertX.desktop
ocertx/
ocertx/__init__.py
ocertx/__main__.py
ocertx/app.py
ocertx/banner.py
ocertx/certificate_parsing.py
ocertx/cli_entry_point.py
ocertx/display_helpers.py
ocertx/help.py
ocertx/identity.py
ocertx/main_menu.py
ocertx/ocsp_revocation_check.py
ocertx/olog_design_system.py
ocertx/save_helpers.py
ocertx/ssl_live_fetch.py
```

---

## 🔍 Transparency

OCertX is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** It uses the Python standard library, plus cryptography when installed.
Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OCertX/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
