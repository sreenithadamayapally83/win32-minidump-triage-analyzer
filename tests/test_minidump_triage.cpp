#include <gtest/gtest.h>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <vector>
#include "minidump_parser.hpp"
#include "win32_dbghelp.hpp"

using namespace Triage;

namespace {

template <typename T>
void append_struct(std::vector<uint8_t>& buf, const T& val) {
    const size_t pos = buf.size();
    buf.resize(pos + sizeof(T));
    std::memcpy(buf.data() + pos, &val, sizeof(T));
}

uint32_t append_utf16_string(std::vector<uint8_t>& buf, const std::string& ascii) {
    const uint32_t rva = static_cast<uint32_t>(buf.size());
    const uint32_t byte_len = static_cast<uint32_t>(ascii.size() * 2);
    append_struct(buf, byte_len);
    for (char c : ascii) {
        buf.push_back(static_cast<uint8_t>(c));
        buf.push_back(0);
    }
    buf.push_back(0);
    buf.push_back(0);
    return rva;
}

std::vector<uint8_t> build_synthetic_crash_dump(uint32_t exc_code,
                                                uint64_t exc_addr,
                                                uint64_t access_type,
                                                uint64_t target_addr) {
    std::vector<uint8_t> buf(sizeof(MinidumpHeader) + 3 * sizeof(MinidumpDirectory), 0);

    const uint32_t mod_name_rva = append_utf16_string(buf, "C:\\Windows\\System32\\ntdll.dll");

    // Stream 1: ModuleListStream (1 module: ntdll.dll @ 0x7FF800000000, size 0x200000)
    const uint32_t mod_stream_rva = static_cast<uint32_t>(buf.size());
    const uint32_t mod_count = 1;
    append_struct(buf, mod_count);
    MinidumpModuleRaw mod{};
    mod.base_of_image = 0x7FF800000000ULL;
    mod.size_of_image = 0x00200000u;
    mod.time_date_stamp = 0x67000000u;
    mod.module_name_rva = mod_name_rva;
    append_struct(buf, mod);
    const uint32_t mod_stream_size = static_cast<uint32_t>(buf.size()) - mod_stream_rva;

    // Stream 2: ThreadListStream (1 thread: TID 4096)
    const uint32_t th_stream_rva = static_cast<uint32_t>(buf.size());
    const uint32_t th_count = 1;
    append_struct(buf, th_count);
    MinidumpThreadRaw th{};
    th.thread_id = 4096u;
    th.priority = 8u;
    th.teb = 0x000000A1B2C30000ULL;
    th.stack_start_of_memory_range = 0x000000A1B2FFF000ULL;
    th.stack_memory.data_size = 0x1000u;
    append_struct(buf, th);
    const uint32_t th_stream_size = static_cast<uint32_t>(buf.size()) - th_stream_rva;

    // Stream 3: ExceptionStream
    const uint32_t exc_stream_rva = static_cast<uint32_t>(buf.size());
    MinidumpExceptionStream exc{};
    exc.thread_id = 4096u;
    exc.exception_record.ntstatus_code = exc_code;
    exc.exception_record.exception_address = exc_addr;
    exc.exception_record.number_parameters = 2;
    exc.exception_record.exception_information[0] = access_type;
    exc.exception_record.exception_information[1] = target_addr;
    append_struct(buf, exc);
    const uint32_t exc_stream_size = static_cast<uint32_t>(buf.size()) - exc_stream_rva;

    MinidumpHeader hdr{};
    hdr.signature = MDMP_SIGNATURE;
    hdr.version = 0x0000A793u;
    hdr.number_of_streams = 3;
    hdr.stream_directory_rva = sizeof(MinidumpHeader);
    hdr.time_date_stamp = 0x67123456u;
    std::memcpy(buf.data(), &hdr, sizeof(MinidumpHeader));

    MinidumpDirectory dirs[3]{};
    dirs[0] = {static_cast<uint32_t>(StreamType::ModuleListStream), {mod_stream_size, mod_stream_rva}};
    dirs[1] = {static_cast<uint32_t>(StreamType::ThreadListStream), {th_stream_size, th_stream_rva}};
    dirs[2] = {static_cast<uint32_t>(StreamType::ExceptionStream),  {exc_stream_size, exc_stream_rva}};
    std::memcpy(buf.data() + sizeof(MinidumpHeader), dirs, sizeof(dirs));

    return buf;
}

} // namespace

TEST(MinidumpParserTest, ParsesAccessViolationAndResolvesModuleRVA) {
    auto dmp = build_synthetic_crash_dump(0xC0000005u, 0x7FF80004A120ULL, 1, 0x00000000DEADBEEFULL);
    CrashReport report = MinidumpParser::parse(dmp);

    ASSERT_EQ(report.modules.size(), 1u);
    EXPECT_EQ(report.modules[0].name, "C:\\Windows\\System32\\ntdll.dll");
    ASSERT_EQ(report.threads.size(), 1u);
    EXPECT_EQ(report.threads[0].thread_id, 4096u);

    ASSERT_TRUE(report.exception.has_value());
    EXPECT_EQ(report.exception->faulting_thread_id, 4096u);
    EXPECT_EQ(report.exception->ntstatus_code, 0xC0000005u);
    EXPECT_EQ(report.exception->faulting_module, "C:\\Windows\\System32\\ntdll.dll");
    EXPECT_EQ(report.exception->module_rva, 0x4A120ULL);
    EXPECT_EQ(report.exception->severity, "CRITICAL");
}

TEST(MinidumpParserTest, ClassifiesNullPointerAndKernelCriticalNtstatusCodes) {
    auto [null_cls, null_sev] = MinidumpParser::classify_ntstatus(0xC0000005u, 0, 0x0000000000000018ULL);
    EXPECT_EQ(null_sev, "MEDIUM-HIGH");
    EXPECT_NE(null_cls.find("Null/Low-Page Read"), std::string::npos);

    auto [heap_cls, heap_sev] = MinidumpParser::classify_ntstatus(0xC0000374u, 0, 0);
    EXPECT_EQ(heap_sev, "CRITICAL");
    EXPECT_NE(heap_cls.find("STATUS_HEAP_CORRUPTION"), std::string::npos);

    auto [gs_cls, gs_sev] = MinidumpParser::classify_ntstatus(0xC0000409u, 0, 0);
    EXPECT_EQ(gs_sev, "CRITICAL");
    EXPECT_NE(gs_cls.find("STATUS_STACK_BUFFER_OVERRUN"), std::string::npos);

    auto [so_cls, so_sev] = MinidumpParser::classify_ntstatus(0xC00000FDu, 0, 0);
    EXPECT_EQ(so_sev, "HIGH");
}

TEST(MinidumpParserTest, RejectsInvalidSignatureAndOutOfBoundsStreamDirectory) {
    std::vector<uint8_t> bad_magic(64, 0xFF);
    EXPECT_THROW(MinidumpParser::parse(bad_magic), std::runtime_error);

    auto truncated = build_synthetic_crash_dump(0xC0000094u, 0x7FF800001000ULL, 0, 0);
    truncated.resize(truncated.size() - 16);
    EXPECT_THROW(MinidumpParser::parse(truncated), std::out_of_range);
}

#ifdef _WIN32
TEST(Win32DbgHelpTest, CapturesAndParsesAuthenticLiveProcessMinidump) {
    const std::string dump_path = "gtest_live_capture.dmp";
    ASSERT_TRUE(LiveDumpCapture::write_current_process_dump(dump_path));

    std::ifstream file(dump_path, std::ios::binary | std::ios::ate);
    ASSERT_TRUE(file.is_open());
    const auto sz = file.tellg();
    file.seekg(0, std::ios::beg);
    std::vector<uint8_t> bytes(static_cast<size_t>(sz));
    file.read(reinterpret_cast<char*>(bytes.data()), sz);
    file.close();
    std::filesystem::remove(dump_path);

    CrashReport report = MinidumpParser::parse(bytes);
    EXPECT_GT(report.modules.size(), 2u);
    EXPECT_GE(report.threads.size(), 1u);
}
#endif
