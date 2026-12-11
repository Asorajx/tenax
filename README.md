<img src="assets/tenax-icon.svg" alt="" width="64">

# Tenax

[![Release](https://img.shields.io/github/v/release/Asorajx/tenax)](https://github.com/Asorajx/tenax/releases/latest)
[![CI](https://github.com/Asorajx/tenax/actions/workflows/ci.yml/badge.svg)](https://github.com/Asorajx/tenax/actions/workflows/ci.yml)

Tenax is a Windows desktop cybersecurity toolkit that brings practical security checks together in one application.

It explains what was detected, why it matters and what to do next. It does not give security scores or claim that anything is safe.

## Features

- Ten tools across Password Security, Scam & Phishing, Network Tools and Device Security
- A read-only Windows security check that needs no administrator rights
- A QR code checker that reads a code from an image without opening it
- Every finding explained in plain language, with a recommended action and technical details
- A privacy note on every tool, and network access that stays off until you turn it on
- Light, dark and system themes, with keyboard shortcuts

## Download

Tenax runs on Windows 10 and 11 (64-bit).

1. Download `Tenax_<version>_x64-setup.exe` from the [latest release](https://github.com/Asorajx/tenax/releases/latest).
2. Run it to install Tenax.

## Running from source

You'll need Node.js, Rust and the Microsoft C++ Build Tools. See [DEVELOPMENT.md](docs/DEVELOPMENT.md) for how to install them. Then open a terminal in the project folder:

```bash
npm install
npm run tauri dev
```

Tenax is built with Tauri, React, TypeScript and Rust.

## Documentation

- [Development](docs/DEVELOPMENT.md)
- [Project report](docs/P06-tenax.md)

## Feedback

Report a bug or suggest a feature on [GitHub Issues](https://github.com/Asorajx/tenax/issues).
