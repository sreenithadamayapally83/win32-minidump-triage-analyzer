#include "minidump_parser.hpp"
#include "win32_dbghelp.hpp"
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <vector>

namespace {

std::vector<uint8_t> read_file_bytes(const std::string& path) {
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    if (!file) {
        throw std::runtime_error("Failed to open minidump file: " + path);
    }
    const auto size = file.tellg();
    file.seekg(0, std::ios::beg);
    std::vector<uint8_t> buf(static_cast<size_t>(size));
    if (size > 0) {
        file.read(reinterpret_cast<char*>(buf.data()), size);
    }
    return buf;
}

void print_report(const std::string& source_name, const Triage::CrashReport& report) {
    const char zero_fill = static_cast<char>(48);
    std::cout << "====================================================================\n";
    std::cout << " WIN32 MINIDUMP & CRASH TRIAGE REPORT\n";
    std::cout << "====================================================================\n";
    std::cout << "Source File       : " << source_name << "\n";
    std::cout << "Streams Parsed    : " << report.stream_count << "\n";
    std::cout << "Loaded Modules    : " << report.modules.size() << "\n";
    std::cout << "Active Threads    : " << report.threads.size() << "\n";

    if (report.exception.has_value()) {
        const auto& ex = *report.exception;
        std::cout << "--------------------------------------------------------------------\n";
        std::cout << "Faulting Thread   : TID " << ex.faulting_thread_id << "\n";
        std::cout << "NTSTATUS Code     : 0x" << std::hex << std::uppercase << std::setw(8) << std::setfill(zero_fill) << ex.ntstatus_code << std::dec << "\n";
        std::cout << "Classification    : " << ex.classification << "\n";
        std::cout << "Triage Severity   : " << ex.severity << "\n";
        std::cout << "Instruction Ptr   : 0x" << std::hex << ex.exception_address << std::dec << "\n";
        std::cout << "Faulting Module   : " << ex.faulting_module << "+0x" << std::hex << ex.module_rva << std::dec << "\n";
        if (ex.ntstatus_code == 0xC0000005u) {
            std::cout << "Target Fault Addr : 0x" << std::hex << ex.target_address << std::dec << "\n";
        }
    } else {
        std::cout << "--------------------------------------------------------------------\n";
        std::cout << "Exception Stream  : None (Snapshot / Hang Dump)\n";
    }

    std::cout << "--------------------------------------------------------------------\n";
    std::cout << "Top Loaded Modules:\n";
    const size_t limit = report.modules.size() < 8 ? report.modules.size() : 8;
    for (size_t i = 0; i < limit; ++i) {
        const auto& m = report.modules[i];
        std::cout << "  [" << i << "] 0x" << std::hex << std::setw(12) << std::setfill(zero_fill) << m.base_address
                  << " (Size: 0x" << std::setw(6) << m.size << ") " << std::dec << m.name << "\n";
    }
    std::cout << "====================================================================\n";
}

} // namespace

int main(int argc, char** argv) {
    try {
        if (argc >= 2) {
            auto bytes = read_file_bytes(argv[1]);
            auto report = Triage::MinidumpParser::parse(bytes);
            print_report(argv[1], report);
            return 0;
        }

#ifdef _WIN32
        const std::string live_dmp = "live_process_snapshot.dmp";
        if (Triage::LiveDumpCapture::write_current_process_dump(live_dmp)) {
            auto bytes = read_file_bytes(live_dmp);
            auto report = Triage::MinidumpParser::parse(bytes);
            print_report(live_dmp + " (Live Win32 DbgHelp Capture)", report);
            std::filesystem::remove(live_dmp);
            return 0;
        }
#endif
        std::cout << "Usage: minidump_triage <path_to_crash.dmp>\n";
        return 0;
    } catch (const std::exception& ex) {
        std::cerr << "[TRIAGE ERROR] " << ex.what() << "\n";
        return 1;
    }
}
