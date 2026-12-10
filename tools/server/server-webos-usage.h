#pragma once

#include <chrono>
#include <cstdint>
#include <memory>
#include <string>

// Optional local worker accounting. The HTTP thread obtains a grant before
// dispatch. The engine thread supplies counts from completed native work.
struct server_webos_usage {
    static std::shared_ptr<server_webos_usage> authorize(const std::string & binding,
            const std::string & native_id, int inputs, int outputs, int & status);
    ~server_webos_usage();

    void checkpoint(uint64_t cached, uint64_t evaluated, uint64_t accepted, bool restored_ram);
    void finish(const char * outcome);

private:
    std::string path;
    std::string execution;
    uint64_t resident = 0;
    uint64_t ram = 0;
    uint64_t fresh = 0;
    uint64_t output = 0;
    bool final = false;
    std::chrono::steady_clock::time_point next_write{};
    void publish(const char * outcome, bool terminal);
};
