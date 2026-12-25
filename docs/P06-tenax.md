# Project 06 - Tenax

Duration: 16 - 23 November 2026

Source code: [github.com/Asorajx/tenax](https://github.com/Asorajx/tenax)

## 1. Overview

Tenax is a Windows desktop cybersecurity toolkit that brings practical security checks together in one application.

It explains what was detected, why it matters, and what to do next. It does not give security scores or claim that anything is safe.

### 1.1 Problem

Checking a password, a link, an email, a certificate and the security settings of a Windows PC involves several different places, such as Windows Security pages, websites and command-line tools. Each reports its results in its own format and level of detail.

Where a check gives a single score or a "safe" verdict, it does not show what the check could not see.

### 1.2 Solution

Tenax groups its tools into three workspaces: Check (links, QR codes and emails), Network (DNS, IP and certificates) and Protect (passwords and Windows security). The title bar holds the workspaces and a sidebar lists the tools of the one open, or becomes a dropdown in a small window. Each tool follows the same structure: an input, the findings, a plain-language explanation, and a recommended action, with technical details available when needed.

Checks run on the device wherever possible, and each tool states what leaves the device when it runs.

### 1.3 Goals

- Explain security findings in plain language
- Show what was detected, why it matters, and what to do next
- Be upfront about the limits of each check
- Keep sensitive data on the device wherever possible
- Never store or send passwords in plain text
- Read Windows settings without changing them
- Feel like a productivity tool, not conventional antivirus software

### 1.4 Key Features

| Feature | Description |
|---|---|
| Password Tools | Estimates how hard a password is to guess, and checks whether it appears in known data breaches. |
| Scam & Phishing Checks | Inspects links, QR codes, email text and email headers for signs of scams, without opening anything. |
| Network Tools | Looks up DNS records, IP address details and TLS certificates. |
| Windows Security Check | Reads the main Windows security settings without changing them or needing administrator rights. |
| Plain-Language Findings | Every result says what was found, why it matters and what to do, with technical details on request. |
| Network Access Switch | Network access stays off until the user turns it on. |
| Privacy Notes | Every tool states what leaves the device when it runs. |

## 2. Scope

The current implementation does not provide:

- Security scores or claims that anything is safe
- Changes to Windows settings
- Accounts, cloud storage, or a database (only the theme and the log view are saved)
- Platforms other than Windows
- A screen lock check
- Checks of certificate revocation or website reputation

## 3. Requirements

### 3.1 Functional Requirements

| ID | Requirement |
|---|---|
| FR-01 | Estimate how hard a password is to guess, and suggest how to make it stronger. |
| FR-02 | Check whether a password appears in known data breaches by sending only the first 5 characters of its SHA-1 hash, with padded responses requested. |
| FR-03 | Inspect a URL for signs of phishing without opening it. |
| FR-04 | Read a QR code from a pasted or chosen image, and check what it holds without opening it. |
| FR-05 | Refuse images over 10 MB or 40 million pixels, and limit QR decoding to 5 seconds. |
| FR-06 | Never show a Wi-Fi password or two-factor secret found in a QR code. |
| FR-07 | Review an email's text for common scam indicators. |
| FR-08 | Read SPF, DKIM, DMARC and routing information from raw email headers of up to 200,000 characters. |
| FR-09 | Look up the DNS records of a domain. |
| FR-10 | Show what kind of address an IP address is, and look up its owner and location only when the user asks. |
| FR-11 | Check a site's TLS certificate and explain what is wrong with it, if anything. |
| FR-12 | Read antivirus, firewall, Windows Update, Secure Boot, TPM, drive encryption, User Account Control, remote access and automatic sign-in settings without changing them. |
| FR-13 | Show "Could not check" when a Windows check fails, and keep running the other checks. |
| FR-14 | Show a Windows Firewall that is off as a note when another firewall is active, and as a warning when none is. |
| FR-15 | Keep network access off at start, send every outside connection through one switch, and cancel running work when it is turned off. |
| FR-16 | Show every result as a finding with a status, what was checked, why it matters, what to do, and expandable technical details. |
| FR-17 | Show a privacy note and a limits note on every tool. |
| FR-18 | Keep each tool's results while switching pages, and discard them when the app closes. Passwords and their results are cleared on leaving the page. |

### 3.2 Non-Functional Requirements

| ID | Category | Requirement |
|---|---|---|
| NFR-01 | Privacy | Passwords are never stored or sent in plain text. |
| NFR-02 | Privacy | No accounts, cloud storage or database. Only the theme and the log view are saved, on the device. The web view's form history is switched off. |
| NFR-03 | Security | QR code contents are treated as untrusted and are never opened, followed or run. |
| NFR-04 | Security | Tauri capabilities and a content security policy limit what the interface can reach. The app's own commands are all available to its single window. |
| NFR-05 | Responsiveness | QR decoding runs in a worker, so a difficult picture cannot freeze the page. |
| NFR-06 | Usability | Light, dark and system themes, keyboard shortcuts, keyboard navigation and a responsive layout. |
| NFR-07 | Compatibility | Runs on Windows 10 and 11. |
| NFR-08 | Maintainability | Windows and network code is kept apart from the code that writes findings, so findings can be tested with made-up values. |
| NFR-09 | Maintainability | Type-checking, the build and the tests run on every push and pull request. |

## 4. Setup & Design

### 4.1 Technology Stack

| Technology | Purpose |
|---|---|
| Tauri 2 | Desktop window, frontend and backend bridge, installer |
| React | Application interface |
| TypeScript | Interface logic and type safety |
| CSS | Styling, design tokens, and responsive layout |
| Rust | Windows checks and network calls |
| Vite | Development server and production build |
| WebView2 | Displays the interface inside the desktop window |
| zxcvbn-ts | Password strength estimation |
| jsQR | Reading QR codes from images |
| Lucide | Icons |

### 4.2 System Architecture

Tenax is two programs in one window, joined by Tauri.

- The frontend is the interface the user sees. It asks the backend to do work by calling a command, then displays the result.
- The backend is written in Rust. It reads Windows settings, makes network calls, and turns raw values into findings.
- Every tool returns results in one shared shape, defined in `finding.rs`, so the interface can show any tool's results the same way.
- The list of tools in `tools.ts` is the single source for the navigation, the Home page, the shortcuts, and each tool's privacy and limits text.
- Tauri capabilities and a content security policy limit what the interface can reach. The app's own commands are all available to its single window.

### 4.3 Design Decisions

- Network calls and Windows checks belong in Rust, not in the interface.
- Every tool reports findings in one shared shape, so the interface can show any tool's results the same way.
- Tools that need the network say so, and tools that only use it when asked ask the user first.
- A collapsed, terminal-style log under the findings says what Tenax read, why, and what it found.
- Dark theme by default, with light and system options.

### 4.4 Installation & Usage

To install Tenax, download `Tenax_<version>_x64-setup.exe` from the [latest release](https://github.com/Asorajx/tenax/releases/latest) and run it.

To run it from source, you need Windows 10 or 11, Node.js, Rust and the Microsoft C++ Build Tools. WebView2 is included with Windows 11. Run `npm install`, then `npm run tauri dev`. The first run compiles the Rust code and can take several minutes. See [DEVELOPMENT.md](DEVELOPMENT.md) for setup details and all commands.

## 5. Methodology

Tenax was built one tool at a time. Each tool follows the same steps: take an input, run the check, turn the result into findings, and show them with an explanation and a recommended action.

The Rust code is split so that the part that talks to Windows or the network is separate from the part that writes findings. This keeps the findings testable without a real system.

Each tool has a privacy note and a limits note, written alongside the tool rather than added afterwards.

GitHub Actions runs type-checking, the build, and the tests on Windows for every push and pull request. Releases are made by pushing a version tag, which builds the installer and attaches it to a draft release that is published by hand.

## 6. Testing & Findings

Tenax includes automated Rust tests for its tools, covering findings, parsing, and the analysis of addresses, emails, QR code contents, and DNS and IP data. A small set of Node tests covers the password rating (`npm test`).

The tests sit next to the code of each tool in [src-tauri/src](../src-tauri/src). See [DEVELOPMENT.md](DEVELOPMENT.md) for how to run them.

GitHub Actions runs the build and the Rust tests on Windows for every push, and has passed on every run checked.

The QR Code Checker was also tested in the real app with 71 generated images, covering different module sizes, awkward screenshot scaling, rotation, perspective, blur, lighting, colour, noise, JPEG compression, a logo in the middle, documents, web pages, a dark window, a 4K screenshot, and several codes in one picture. Of these, 69 were read correctly with no wrong readings. The two that were not read were a very low contrast code and a code under heavy noise. Several codes in one picture are read well up to two and mostly up to six.

Files that were not images, a GIF, a WebP, truncated and corrupt images, a header claiming 4 billion pixels, and a 40000 by 1 picture each ended with a plain message. The page never froze and nothing was sent anywhere.

The 0.2.1 installer was built, installed, started, and uninstalled on a Windows PC. The QR worker has not yet been tried inside the installed app.

The automated tests provide repeatable checks, but they do not replace manual review on different Windows editions, such as a machine with BitLocker turned on.

## 7. Limitations & Risks

- Drive encryption is read from a Windows property that Microsoft does not document. On Windows 11 Home it returns no value, so the card shows "Limited" and cannot say whether the drive is protected.
- The encrypted states for drive encryption have not been seen on a real machine.
- The Tamper Protection values for "off" and "on" come from Microsoft's past documentation and have not been tested live. Only "on" has been seen.
- jsQR cannot read every QR code. It misses some non-English text, unusual text encodings, and codes that are very low contrast or under heavy noise.
- The QR Code Checker cannot see where a short link finally leads, or whether a sticker covers a genuine code.
- The URL Checker, QR Code Checker, and Email Scam Checker look for suspicious patterns. They do not visit a site or check its reputation.
- Breached Passwords relies on the Have I Been Pwned database, which may not contain every compromised password.
- IP Information uses an outside service for owner and location, and its results may be approximate.
- The TLS Certificate tool does not check revocation, and a trusted certificate does not mean a site is safe.
- A Windows Firewall that is off while a security suite reports its own firewall is shown as a note. Tenax only knows what the suite reports to Windows.
- Phone photos and printed QR codes have not been tested, because Tenax is a desktop app.

## 8. Challenges

| Challenge | How it was handled |
|---|---|
| Compiling Rust creates several GB of files that change on every build, which caused slow syncing and failed builds inside OneDrive. | The build files were moved outside the synced folder, since they can be recreated at any time. |
| The drive encryption property returns no value on Windows 11 Home, and the documented route needs administrator rights. | The card shows "Limited" instead of guessing, and the limit is explained to the user. |
| A failed Windows check could look like a pass. | A failed check shows "Could not check" and is never counted as a pass. |
| A Windows Firewall that is off may be intentional when a security suite is installed. | The finding is a note when another firewall is active, and a warning when none is. |
| Dropping a file onto the window is handled by Tauri and not the page. | The QR Code Checker takes an image from paste or a Choose image button instead. |
| A picture full of detail could freeze the page while a QR code was searched for. | Decoding runs in a worker with a size check up front and a 5 second limit. |
| jsQR could lose codes that sit close together. | If the whole picture gives nothing, it is cut into smaller parts and each part is searched. |
| A real progress percentage would jump and stall, because most Windows checks finish quickly and Windows Update takes longer. | The loading icon fills quickly and keeps slowing, and only the results arriving fill it completely. |

## 9. Lessons Learned

- Never let a failure look like success. Showing "Could not check" separately from a pass is more honest than hiding a failed check.
- Test undocumented platform behaviour on real machines. Drive encryption on Windows 11 Home behaved differently from what the documentation suggested.
- Keep large, rebuildable build output out of synced folders. Moving the Rust build files out of OneDrive fixed slow syncing and failed builds.
- Move heavy work off the main thread and give it a time limit. Reading QR codes in a worker keeps the app responsive on difficult pictures.
- Show progress honestly when it cannot be measured. A loading icon that slows down felt more trustworthy than a percentage that jumped and stalled.

## 10. Future Improvements

- **Release**
  - Check the QR worker inside the installed app.
- **Windows Security**
  - Add a screen lock check.
  - Check drive encryption on a Windows Pro or Enterprise machine with BitLocker turned on.
  - Consider an optional helper for BitLocker that asks for administrator rights only when the user chooses to run it.
- **Interface**
  - Redesign the Home page now that the tools return real findings.
