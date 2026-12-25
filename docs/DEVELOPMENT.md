# Development

How to build and test Tenax from source.

## Requirements

Tenax is a desktop application, so it needs more than Node.js. Install these once:

| Requirement | Purpose |
| --- | --- |
| Windows 10 or 11 | Tenax is built for Windows |
| [Node.js](https://nodejs.org/) and npm | Builds the interface |
| [Rust](https://www.rust-lang.org/tools/install) | Compiles the desktop application |
| Microsoft C++ Build Tools | Links the compiled code into a Windows program |
| WebView2 | Included with Windows 11 |

Rust and the C++ Build Tools can be installed from a terminal with winget:

```bash
winget install --id Microsoft.VisualStudio.2022.BuildTools --override "--wait --passive --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
```

```bash
winget install --id Rustlang.Rustup
```

Close and reopen the terminal afterwards, then check that Rust is available:

```bash
cargo --version
```

See the [Tauri prerequisites](https://tauri.app/start/prerequisites/) for more detail.

## Run the application

Open a terminal in the project folder.

Install the dependencies:

```bash
npm install
```

Start the desktop application:

```bash
npm run tauri dev
```

The first run compiles the Rust code and can take several minutes. Later runs take a few seconds.

Other useful commands:

```bash
npm run dev         # run only the interface in a browser
npm run build       # type-check and build the interface
npm test            # test the interface rules
npm run tauri build # build the Windows installer
```

Run the Rust tests from the `src-tauri` folder:

```bash
cargo test
```

If PowerShell blocks npm, use `npm.cmd` instead of `npm`.
