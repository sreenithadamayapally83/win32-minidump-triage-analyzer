# Win32 Minidump & User-Mode Crash Triage Analyzer

[![Win32 Minidump Triage CI](https://github.com/sreenithadamayapally83/win32-minidump-triage-analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/sreenithadamayapally83/win32-minidump-triage-analyzer/actions/workflows/ci.yml)
![Language](https://img.shields.io/badge/C%2B%2B-20-blue)
![Platform](https://img.shields.io/badge/Platform-Windows%20Win32%20%7C%20Linux%20CI-lightgrey)

A C++20 **Windows User-Mode Minidump (`.dmp`) Binary Parser and Automated Crash Triage Engine** combining a zero-dependency binary `MDMP` stream decoder with native **Win32 `DbgHelp` live process dump capture** (`MiniDumpWriteDump`).

## Architecture & Capabilities

| Component | Implementation | Details |
| :--- | :--- | :--- |
| **Binary `MDMP` Parser** | `include/minidump_parser.hpp` | Parses `MINIDUMP_HEADER`, stream directory RVAs, `ExceptionStream`, `ModuleListStream` (UTF-16 names), and `ThreadListStream` over `std::span<const uint8_t>` |
| **NTSTATUS Triage Engine** | `MinidumpParser::classify_ntstatus` | Classifies `0xC0000005` (Access Violation Read/Write/DEP + Null-Page vs. Wild Pointer), `0xC00000FD` (Stack Overflow), `0xC0000374` (Heap Corruption), `0xC0000409` (`/GS` Overrun), and `0xC0000094` (Divide by Zero) |
| **Module + RVA Resolver** | Address-Range Mapping | Resolves faulting instruction pointers to `module.dll+0xRVA` offsets across loaded PE images |
| **Win32 `DbgHelp` PAL** | `include/win32_dbghelp.hpp` | Live Windows process snapshot capture via `CreateFileA` + `MiniDumpWriteDump` |


## Verified Live Windows Capture Output

```text
Source File       : live_process_snapshot.dmp (Live Win32 DbgHelp Capture)
Streams Parsed    : 12
Loaded Modules    : 21 (ntdll.dll, kernel32.dll, KERNELBASE.dll, ucrtbase.dll, dbghelp.dll, ...)
Active Threads    : 4
Exception Stream  : None (Snapshot / Hang Dump)
```

## Build, Test & Sanitizer Verification

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
./build/minidump_triage
```

### Bugs Found & Fixed During Verification
1. **Win32 SDK `exception_code` Macro Collision:** Renamed internal struct field from `exception_code` to `ntstatus_code` after discovering `<windows.h>` / `<excpt.h>` defines `#define exception_code _exception_code`.
2. **Bounds-Checked Stream & UTF-16 RVA Decoding:** Added strict 64-bit overflow-safe bounds checks on `MINIDUMP_DIRECTORY`, `MINIDUMP_STRING`, and stream payload descriptors verified under Linux ASan + UBSan.

