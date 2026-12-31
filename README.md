<h1 align="center">🦉 OImageScan</h1>

<p align="center"><b>Container Image / Layer Inspector</b><br/>
docker save / OCI tar · manifest · layers · build history · risky-file scan</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Go-1.22%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OImageScan/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Inspect only container images you own or have authorisation to examine. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OImageScan is fully open source.** The complete source code is published in
> this repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OImageScan is an offline container image / layer inspector written in Go. A docker save tarball is a goldmine of secrets, shell history and leftover build junk, but most scanners want a running daemon. I wanted a pure offline inspector: open the tar, walk the layers, surface risky files and the build history, and grade it. Reports export as txt, Markdown, JSON, CSV or SARIF where applicable, and everything runs as one static binary with no third-party modules.

---

## 💭 Why I built this

A docker save tarball is a goldmine of secrets, shell history and leftover build junk, but most scanners want a running daemon. I wanted a pure offline inspector: open the tar, walk the layers, surface risky files and the build history, and grade it. That is OImageScan.

— Khaled.s.Haddad

---

## ✨ Features

- Inspect **docker save** / OCI tar images with no daemon
- Manifest, layer sizes, build history and risky-file content scan
- Flags shell history, keys, and other leftovers
- Interactive views and a synthetic in-memory demo
- Built-in self-test
- Standard library only — one static binary, fully offline
- A damaged layer or one that cannot be read is an **error**, never a clean result
- Public certificates, links and the usual setuid programs of Linux raise no alarm
- Reports as **html, json, csv or txt**

---

## ⚙️ Requirements

- **Linux**
- From source: Go 1.22 or newer (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OImageScan` from the
[v2.0.0 release](https://github.com/owlsecx/OImageScan/releases/tag/v2.0.0):

```bash
chmod +x OImageScan
./OImageScan
```

**From source:**

```bash
git clone https://github.com/owlsecx/OImageScan.git
cd OImageScan
go build -o OImageScan .
./OImageScan
# or install it into your Go bin directory:
go install github.com/owlsecx/OImageScan@latest
```

---

## 🚀 Usage

```bash
# inspect a docker-save / OCI tar
OImageScan --input image.tar

# risky-file scan only
OImageScan --input image.tar --scan

# summary + build history
OImageScan --input image.tar --summary --history

# synthetic example image, built in memory
OImageScan --demo

# everything in one page
OImageScan --input image.tar --output image.html
```

Run `OImageScan` with no flags for the interactive menu. `--help` lists every flag.
Exit codes: `0` done, `1` error or a layer that could not be read, `2` wrong option.

---

## 🗂️ Project layout

```
main.go      flags, "analyse all", entry point
ui.go        colours, banner, prompts and tables
image.go     tar / manifest / config loading and layer sizing
scan.go      the risky-file content scan
render.go    the summary / layers / history / risks views
tui.go       interactive menu and per-section actions
help.go      in-app help pages
selftest.go  a synthetic demo image and self-tests
report.go    the report of an archive and its txt/json/csv/html export
html.go      parts of the HTML page
```

---

## 🔍 Transparency

OImageScan is fully open source: the complete code is in this repository, so you can
read exactly what it does. **No telemetry, no analytics, no licence check-in.**
It uses only the Go standard library. Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OImageScan/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
