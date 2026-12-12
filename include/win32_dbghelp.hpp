#pragma once
#include <string>
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <dbghelp.h>
#endif

namespace Triage {
class LiveDumpCapture {
public:
    static bool write_current_process_dump(const std::string& output_path) {
#ifdef _WIN32
        HANDLE hFile = CreateFileA(output_path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hFile == INVALID_HANDLE_VALUE) return false;
        BOOL ok = MiniDumpWriteDump(GetCurrentProcess(), GetCurrentProcessId(), hFile, MiniDumpNormal, nullptr, nullptr, nullptr);
        CloseHandle(hFile);
        return ok == TRUE;
#else
        (void)output_path;
        return false;
#endif
    }
};
}
