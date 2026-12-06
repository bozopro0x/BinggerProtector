<div align="center">

# BinggerProtector

**.NET Assembly Obfuscator & Protector**

[![Runtime](https://img.shields.io/badge/.NET-9.0%20Windows-512BD4?style=flat-square&logo=dotnet)](https://dotnet.microsoft.com/)
[![Language](https://img.shields.io/badge/C%23-12-239120?style=flat-square&logo=csharp)](https://learn.microsoft.com/en-us/dotnet/csharp/)
[![Version](https://img.shields.io/badge/Version-1.0.0-4CAF50?style=flat-square)](https://github.com/bozopro0x/BinggerProtector/releases)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue?style=flat-square)](LICENSE)

![BinggerProtector UI](docs/ui-main.png)

</div>

---

## Overview

**BinggerProtector** is an offline .NET assembly protector written in C# using `dnlib`. It ships with a WPF desktop interface and a CLI runner for symbol renaming, authenticated string encryption, IL control-flow flattening, call-site proxying, and runtime integrity checks across .NET executables and libraries.

> [!IMPORTANT]
> **Authorized Use Only**: Intended strictly for software intellectual property protection and authorized security research on assemblies you own or have permission to modify. Licensed under the **Apache License, Version 2.0** ([`LICENSE`](LICENSE)).

---

## Interface Overview

![BinggerProtector Annotated Interface](docs/ui-annotated.png)

| # | Area | Function |
| :-: | :--- | :--- |
| **1** | **Icon Navigation** | Switches between **Protection**, **Build Logs**, and **About**. |
| **2** | **Profile Presets** | Applies `Standard`, `Balanced`, or `Maximum` protection configurations. |
| **3** | **Target & Run** | Selects `.exe`/`.dll` assemblies via file picker or drag-and-drop and starts protection. |
| **4** | **Pipeline & Coverage** | Displays runtime metadata, active pass coverage meters, stage pipeline, and build progress. |
| **5** | **Protection Modules** | Toggles individual IL transformation, encryption, and runtime guard passes (`*_protected.exe` / `.dll`). |

---

## Protection Passes

| Pass | Class | Implementation Summary |
| :--- | :--- | :--- |
| **Symbol Renaming** | `RenamingPass` | Renames eligible types, methods, fields, properties, and events while preserving virtual/interface overrides, serialization contracts, and WPF XAML/BAML bindings. |
| **String Encryption** | `StringEncryptionPass` | Extracts literal strings into a ChaCha20-Poly1305 encrypted payload with HKDF-SHA256 per-build key derivation, decoded on demand at runtime. |
| **Control Flow Flattening** | `ControlFlowPass` | Analyzes IL basic blocks and stack state, transforming method bodies with `switch` dispatchers, MBA predicates, and state encoding. |
| **Reference Proxy** | `ReferenceProxyPass` | Routes external `call` / `callvirt` sites through generated static helper stubs. |
| **Anti-Debug Guard** | `AntiDebugPass` | Injects Win32/NTAPI and managed debugger checks into `<Module>.cctor`, distributed pulse checks, and watchdog threads. |
| **Anti-Tamper Seal** | `AntiTamperPass` | Records normalized IL method hashes, binds module `MVID`, and verifies a keyed SHA-256 disk integrity trailer (`AntiTamperJitPass` + `BpJitHook_*.dll` provide an optional experimental JIT hook stub). |
| **Anti-Dump Guard** | `AntiDumpPass` | Optionally sanitizes in-memory PE headers via `VirtualProtect` after module load. |

---

## Supported Targets

- **.NET Framework 4.x** (`AnyCPU`, `x64`, `x86` — Console & WinForms)
- **.NET 6.0 / 7.0 / 8.0 / 9.0 / 10.0** (Console applications, class libraries, third-party dependencies, WinForms, and WPF)
- Fully **offline** execution with zero network calls in either protection passes or injected runtime code

---

## CLI Usage

```bat
BinggerProtector.CLI.exe --inspect MyApp.exe
BinggerProtector.CLI.exe --in MyApp.exe --out MyApp_protected.exe --preset balanced
BinggerProtector.CLI.exe --in MyLibrary.dll --preset maximum
```

---

## Repository Layout

```text
BinggerProtector/
├── .github/workflows/
│   ├── ci.yml
│   └── release.yml
├── docs/
│   ├── ui-main.png
│   └── ui-annotated.png
├── native/JitHook/
│   ├── NativeJitHook.cpp
│   └── Stubs/             (BpJitHook_x64.dll, BpJitHook_x86.dll)
├── src/
│   ├── BinggerProtector.Core/
│   │   ├── Common/        (CryptoEngine, GuardRuntime, IlInjector, KeyManagement, NameGenerator, PeHelper)
│   │   ├── Pipeline/      (ProtectionPipeline)
│   │   └── Protections/   (AntiDebug, AntiDump, AntiTamper, ControlFlow, ReferenceProxy, Renaming, StringEncryption)
│   ├── BinggerProtector.CLI/
│   └── BinggerProtector.UI/
├── BinggerProtector.sln
├── CHANGELOG.md
├── LICENSE
├── SECURITY.md
└── README.md
```

---

## Building from Source

Requires **.NET 9.0 SDK** on Windows (`net9.0-windows`):

```bat
dotnet build BinggerProtector.sln -c Release
```

- **GUI**: `src\BinggerProtector.UI\bin\Release\net9.0-windows\BinggerProtector.exe`
- **CLI**: `src\BinggerProtector.CLI\bin\Release\net9.0-windows\BinggerProtector.CLI.exe`

---

## License

Copyright 2026 **BOZO**. Licensed under the **Apache License, Version 2.0**. See [`LICENSE`](LICENSE).
