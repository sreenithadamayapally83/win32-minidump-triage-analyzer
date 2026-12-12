#pragma once

#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

namespace Triage {

constexpr uint32_t MDMP_SIGNATURE = 0x504D444D;

enum class StreamType : uint32_t {
    UnusedStream       = 0,
    ThreadListStream   = 3,
    ModuleListStream   = 4,
    MemoryListStream   = 5,
    ExceptionStream    = 6,
    SystemInfoStream   = 7
};

#pragma pack(push, 1)
struct MinidumpHeader {
    uint32_t signature;
    uint32_t version;
    uint32_t number_of_streams;
    uint32_t stream_directory_rva;
    uint32_t checksum;
    uint32_t time_date_stamp;
    uint64_t flags;
};

struct MinidumpLocationDescriptor {
    uint32_t data_size;
    uint32_t rva;
};

struct MinidumpDirectory {
    uint32_t stream_type;
    MinidumpLocationDescriptor location;
};

struct MinidumpExceptionRecord {
    uint32_t ntstatus_code;
    uint32_t exception_flags;
    uint64_t exception_record;
    uint64_t exception_address;
    uint32_t number_parameters;
    uint32_t unused_alignment;
    uint64_t exception_information[15];
};

struct MinidumpExceptionStream {
    uint32_t thread_id;
    uint32_t alignment;
    MinidumpExceptionRecord exception_record;
    MinidumpLocationDescriptor thread_context;
};

struct MinidumpModuleRaw {
    uint64_t base_of_image;
    uint32_t size_of_image;
    uint32_t checksum;
    uint32_t time_date_stamp;
    uint32_t module_name_rva;
    uint8_t  version_info[52];
    MinidumpLocationDescriptor cv_record;
    MinidumpLocationDescriptor misc_record;
    uint64_t reserved0;
    uint64_t reserved1;
};

struct MinidumpThreadRaw {
    uint32_t thread_id;
    uint32_t suspend_count;
    uint32_t priority_class;
    uint32_t priority;
    uint64_t teb;
    uint64_t stack_start_of_memory_range;
    MinidumpLocationDescriptor stack_memory;
    MinidumpLocationDescriptor thread_context;
};
#pragma pack(pop)

struct ParsedModule {
    std::string name;
    uint64_t base_address = 0;
    uint32_t size = 0;
    uint32_t timestamp = 0;
};

struct ParsedThread {
    uint32_t thread_id = 0;
    uint32_t priority = 0;
    uint64_t teb = 0;
    uint64_t stack_start = 0;
    uint32_t stack_size = 0;
};

struct ParsedException {
    uint32_t faulting_thread_id = 0;
    uint32_t ntstatus_code = 0;
    uint64_t exception_address = 0;
    uint64_t access_type = 0;
    uint64_t target_address = 0;
    std::string classification;
    std::string severity;
    std::string faulting_module;
    uint64_t module_rva = 0;
};

struct CrashReport {
    uint32_t timestamp = 0;
    uint32_t stream_count = 0;
    std::vector<ParsedModule> modules;
    std::vector<ParsedThread> threads;
    std::optional<ParsedException> exception;
};

class MinidumpParser {
public:
    static std::pair<std::string, std::string> classify_ntstatus(uint32_t code, uint64_t access_type, uint64_t target_addr) {
        switch (code) {
            case 0xC0000005u: {
                const char* op = (access_type == 1) ? "Write" : (access_type == 8 ? "DEP/Execute" : "Read");
                if (target_addr < 0x10000ULL) {
                    return {std::string("EXCEPTION_ACCESS_VIOLATION (Null/Low-Page ") + op + ")", "MEDIUM-HIGH"};
                }
                return {std::string("EXCEPTION_ACCESS_VIOLATION (Invalid Memory ") + op + ")", "CRITICAL"};
            }
            case 0xC00000FDu:
                return {"EXCEPTION_STACK_OVERFLOW (Stack Exhaustion)", "HIGH"};
            case 0xC0000094u:
                return {"EXCEPTION_INT_DIVIDE_BY_ZERO", "MEDIUM"};
            case 0xC0000374u:
                return {"STATUS_HEAP_CORRUPTION (RtlReportCriticalFailure)", "CRITICAL"};
            case 0xC0000409u:
                return {"STATUS_STACK_BUFFER_OVERRUN (/GS Security Check Failure)", "CRITICAL"};
            case 0x80000003u:
                return {"EXCEPTION_BREAKPOINT (__debugbreak / Int3)", "LOW"};
            default:
                return {"UNHANDLED_NTSTATUS_EXCEPTION", "HIGH"};
        }
    }

    static CrashReport parse(std::span<const uint8_t> buffer) {
        if (buffer.size() < sizeof(MinidumpHeader)) {
            throw std::runtime_error("Buffer smaller than MinidumpHeader");
        }

        MinidumpHeader header{};
        std::memcpy(&header, buffer.data(), sizeof(MinidumpHeader));

        if (header.signature != MDMP_SIGNATURE) {
            throw std::runtime_error("Invalid Minidump signature (expected MDMP)");
        }

        const uint64_t dir_bytes = static_cast<uint64_t>(header.number_of_streams) * sizeof(MinidumpDirectory);
        if (header.stream_directory_rva + dir_bytes > buffer.size()) {
            throw std::out_of_range("Stream directory extends beyond file bounds");
        }

        CrashReport report;
        report.timestamp = header.time_date_stamp;
        report.stream_count = header.number_of_streams;

        std::optional<MinidumpLocationDescriptor> exc_loc;

        for (uint32_t i = 0; i < header.number_of_streams; ++i) {
            MinidumpDirectory dir{};
            const size_t offset = header.stream_directory_rva + i * sizeof(MinidumpDirectory);
            std::memcpy(&dir, buffer.data() + offset, sizeof(MinidumpDirectory));

            if (static_cast<uint64_t>(dir.location.rva) + dir.location.data_size > buffer.size()) {
                throw std::out_of_range("Stream payload exceeds minidump bounds");
            }

            const auto stream_type = static_cast<StreamType>(dir.stream_type);
            if (stream_type == StreamType::ModuleListStream) {
                parse_modules(buffer, dir.location, report.modules);
            } else if (stream_type == StreamType::ThreadListStream) {
                parse_threads(buffer, dir.location, report.threads);
            } else if (stream_type == StreamType::ExceptionStream) {
                exc_loc = dir.location;
            }
        }

        if (exc_loc.has_value()) {
            report.exception = parse_exception(buffer, *exc_loc, report.modules);
        }

        return report;
    }

private:
    static std::string read_utf16_string(std::span<const uint8_t> buffer, uint32_t rva) {
        if (static_cast<uint64_t>(rva) + 4 > buffer.size()) {
            throw std::out_of_range("MINIDUMP_STRING length out of bounds");
        }
        uint32_t byte_len = 0;
        std::memcpy(&byte_len, buffer.data() + rva, sizeof(uint32_t));
        if (static_cast<uint64_t>(rva) + 4 + byte_len > buffer.size()) {
            throw std::out_of_range("MINIDUMP_STRING payload out of bounds");
        }
        std::string ascii;
        ascii.reserve(byte_len / 2);
        for (uint32_t i = 0; i + 1 < byte_len; i += 2) {
            uint16_t ch = static_cast<uint16_t>(buffer[rva + 4 + i]) |
                          (static_cast<uint16_t>(buffer[rva + 4 + i + 1]) << 8);
            if (ch == 0) break;
            ascii.push_back(ch < 128 ? static_cast<char>(ch) : static_cast<char>(0x3F));
        }
        return ascii;
    }

    static void parse_modules(std::span<const uint8_t> buffer, MinidumpLocationDescriptor loc, std::vector<ParsedModule>& out) {
        if (loc.data_size < sizeof(uint32_t)) {
            throw std::out_of_range("Truncated ModuleListStream");
        }
        uint32_t count = 0;
        std::memcpy(&count, buffer.data() + loc.rva, sizeof(uint32_t));
        const uint64_t needed = sizeof(uint32_t) + static_cast<uint64_t>(count) * sizeof(MinidumpModuleRaw);
        if (needed > loc.data_size) {
            throw std::out_of_range("ModuleListStream entry count exceeds stream size");
        }

        for (uint32_t i = 0; i < count; ++i) {
            MinidumpModuleRaw raw{};
            const size_t off = loc.rva + sizeof(uint32_t) + i * sizeof(MinidumpModuleRaw);
            std::memcpy(&raw, buffer.data() + off, sizeof(MinidumpModuleRaw));

            ParsedModule mod;
            mod.base_address = raw.base_of_image;
            mod.size = raw.size_of_image;
            mod.timestamp = raw.time_date_stamp;
            mod.name = read_utf16_string(buffer, raw.module_name_rva);
            out.push_back(std::move(mod));
        }
    }

    static void parse_threads(std::span<const uint8_t> buffer, MinidumpLocationDescriptor loc, std::vector<ParsedThread>& out) {
        if (loc.data_size < sizeof(uint32_t)) {
            throw std::out_of_range("Truncated ThreadListStream");
        }
        uint32_t count = 0;
        std::memcpy(&count, buffer.data() + loc.rva, sizeof(uint32_t));
        const uint64_t needed = sizeof(uint32_t) + static_cast<uint64_t>(count) * sizeof(MinidumpThreadRaw);
        if (needed > loc.data_size) {
            throw std::out_of_range("ThreadListStream entry count exceeds stream size");
        }

        for (uint32_t i = 0; i < count; ++i) {
            MinidumpThreadRaw raw{};
            const size_t off = loc.rva + sizeof(uint32_t) + i * sizeof(MinidumpThreadRaw);
            std::memcpy(&raw, buffer.data() + off, sizeof(MinidumpThreadRaw));

            ParsedThread th;
            th.thread_id = raw.thread_id;
            th.priority = raw.priority;
            th.teb = raw.teb;
            th.stack_start = raw.stack_start_of_memory_range;
            th.stack_size = raw.stack_memory.data_size;
            out.push_back(th);
        }
    }

    static ParsedException parse_exception(std::span<const uint8_t> buffer,
                                           MinidumpLocationDescriptor loc,
                                           const std::vector<ParsedModule>& modules) {
        if (loc.data_size < sizeof(MinidumpExceptionStream)) {
            throw std::out_of_range("Truncated ExceptionStream");
        }
        MinidumpExceptionStream raw{};
        std::memcpy(&raw, buffer.data() + loc.rva, sizeof(MinidumpExceptionStream));

        ParsedException exc;
        exc.faulting_thread_id = raw.thread_id;
        exc.ntstatus_code = raw.exception_record.ntstatus_code;
        exc.exception_address = raw.exception_record.exception_address;
        if (raw.exception_record.number_parameters >= 2) {
            exc.access_type = raw.exception_record.exception_information[0];
            exc.target_address = raw.exception_record.exception_information[1];
        }

        auto [cls, sev] = classify_ntstatus(exc.ntstatus_code, exc.access_type, exc.target_address);
        exc.classification = std::move(cls);
        exc.severity = std::move(sev);
        exc.faulting_module = "<unmapped>";

        for (const auto& mod : modules) {
            if (exc.exception_address >= mod.base_address &&
                exc.exception_address < (mod.base_address + mod.size)) {
                exc.faulting_module = mod.name;
                exc.module_rva = exc.exception_address - mod.base_address;
                break;
            }
        }
        return exc;
    }
};

} // namespace Triage
