<h1 align="center">🦉 OByteForge</h1>

<p align="center"><b>Hex Inspector · Editor · Binary Workbench</b><br/>
hex view · entropy &amp; stats · strings/IOC · diff · patch · carve · XOR · ELF/PE/Mach-O</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Go-1.22%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OByteForge/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Inspect only files you are authorised to analyse. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OByteForge is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OByteForge is a byte-level workbench for binary and forensic work: a paged hex
viewer, file-type identification, entropy and randomness statistics, string /
IOC extraction, binary diff and patch, embedded-object carving, XOR
(single-key and brute force), ELF / PE / Mach-O header + hardening inspection,
and conversion to C array / Python / Go / Rust / base64 / hex.

---

## 💭 Why I built this

Every binary task I do ends up being five tools: `xxd` to look, `ent` for
entropy, `strings` for text, `cmp`/`radiff2` to diff, `dd` to patch, `binwalk`
to carve, plus a one-off script to dump bytes as a Go slice. I wanted one
offline workbench that does all of it with consistent output and a JSON mode, so
I can inspect, diff, patch and carve a file without leaving the tool — and paste
the bytes straight into code. That is OByteForge.

---

## ✨ Features

- **Hex dump** (offset/length), **search** (hex / text / utf16 / regex)
- **File info** — type, size, hashes, entropy, embedded-file detection
- **Strings** extraction with IOC highlighting and grep
- **Entropy per block** and **randomness stats** (chi-square, mean, π, serial corr.)
- **Binary diff**, **patch** (write bytes at offset, in place or to a copy), **extract**
- **Carving** of embedded files; **XOR** with a key and single-byte **brute force**
- **ELF / PE / Mach-O** header + hardening inspection
- **Convert** bytes to C array / Python / Go / Rust / base64 / hex / hexdump
- JSON output, report save, interactive menu + CLI
- **Carving** follows the structure of 25 formats, so a carved file equals the original

---

## ⚙️ Requirements

- **Linux**
- From source: Go 1.22 or newer (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OByteForge` from the
[v2.0.0 release](https://github.com/owlsecx/OByteForge/releases/tag/v2.0.0):

```bash
chmod +x OByteForge
./OByteForge
```

**From source:**

```bash
git clone https://github.com/owlsecx/OByteForge.git
cd OByteForge
go build -o OByteForge .
./OByteForge
```

---

## 🚀 Usage

```bash
OByteForge                               # interactive menu
OByteForge --info malware.bin --json
OByteForge --strings malware.bin --ioc
OByteForge --carve firmware.bin --out carved/
OByteForge --diff a.bin b.bin
OByteForge --convert shellcode.bin --to go

OByteForge --info malware.bin --save report.html   # one self-contained page
```

---

## 🗂️ Project layout

A single Go module (`package main`), standard library only:

```
app.go
banner.go
cli.go
config.go
doc.go
engines.go
files.go
format.go
help.go
html.go
input.go
main.go
report_html.go
modules.go
settings.go
signatures.go
ui.go
```

---

## 🔍 Transparency

OByteForge is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** It uses
only the Go standard library. Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OByteForge/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
