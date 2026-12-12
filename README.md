# Win32 Minidump & User-Mode Crash Triage Analyzer

[![Win32 Minidump Triage CI](https://github.com/sreenithadamayapally83/win32-minidump-triage-analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/sreenithadamayapally83/win32-minidump-triage-analyzer/actions/workflows/ci.yml)
![Language](https://img.shields.io/badge/C%2B%2B-20-00599C?logo=cplusplus)
![Platform](https://img.shields.io/badge/Platform-Windows%20Win32%20DbgHelp%20%7C%20Linux%20CI-lightgrey)

A C++20 **Windows User-Mode Minidump (`.dmp`) Binary Parser & Automated Crash Triage Engine** pairing a zero-dependency `MDMP` stream decoder with native **Win32 `DbgHelp` live process dump capture** (`MiniDumpWriteDump`).

---

## Crash Triage Pipeline Architecture

```mermaid
flowchart LR
    subgraph Capture["Live Capture / Input"]
        WIN["Win32 DbgHelp PAL<br/>MiniDumpWriteDump()"]
        DMP["User-Mode .dmp File<br/>std::span&lt;const uint8_t&gt;"]
    end
    subgraph Parser["Bounds-Checked MDMP Decoder"]
        HDR["MINIDUMP_HEADER<br/>Magic 0x504D444D + Directory RVAs"]
        EXC["ExceptionStream (6)<br/>Thread ID, Code, Fault RIP"]
        MOD["ModuleListStream (4)<br/>BaseOfImage, Size, UTF-16 DLL Name"]
        THR["ThreadListStream (3)<br/>Active Thread Contexts & TEBs"]
    end
    subgraph Triage["Automated Root-Cause Triage"]
        NT["NTSTATUS Classifier<br/>0xC0000005 / 0xC0000374 / 0xC0000409"]
        RVA["Module + RVA Resolver<br/>module.dll + 0xOffset"]
    end
    WIN --> DMP
    DMP --> HDR
    HDR --> EXC & MOD & THR
    EXC --> NT
    EXC & MOD --> RVA
    style Capture fill:#1e293b,stroke:#38bdf8,color:#f8fafc
    style Parser fill:#0f172a,stroke:#22c55e,color:#f8fafc
    style Triage fill:#1e293b,stroke:#f59e0b,color:#f8fafc
```

---

## Supported NTSTATUS Exception Signatures

| NTSTATUS Code | Symbolic Name | Automated Triage Classification |
| :--- | :--- | :--- |
| `0xC0000005` | `STATUS_ACCESS_VIOLATION` | Decodes Read (`0`), Write (`1`), or DEP/NX (`8`) violation + distinguishes Null-Page Dereference (`< 0x10000`) vs. Wild/Dangling Pointer |
| `0xC00000FD` | `STATUS_STACK_OVERFLOW` | Stack guard page exhaustion / unbounded recursion |
| `0xC0000374` | `STATUS_HEAP_CORRUPTION` | Windows NT Heap metadata corruption / double-free |
| `0xC0000409` | `STATUS_STACK_BUFFER_OVERRUN` | `/GS` security cookie failure (`__fastfail` termination) |
| `0xC0000094` | `STATUS_INTEGER_DIVIDE_BY_ZERO` | Hardware integer divide-by-zero fault |

---

## Verified Live Windows Capture Output

```text
Source File       : live_process_snapshot.dmp (Live Win32 DbgHelp Capture)
Streams Parsed    : 12
Loaded Modules    : 21 (ntdll.dll, kernel32.dll, KERNELBASE.dll, ucrtbase.dll, dbghelp.dll, ...)
Active Threads    : 4
Exception Stream  : None (Snapshot / Hang Dump)
```

---

## Build & Verification

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
./build/minidump_triage
```
