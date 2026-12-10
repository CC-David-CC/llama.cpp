#include "server-webos-usage.h"

#include "log.h"
#include <cpp-httplib/httplib.h>
#include <nlohmann/json.hpp>

#include <cstdlib>
#include <stdexcept>
#include <system_error>
#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

using json = nlohmann::ordered_json;

std::shared_ptr<server_webos_usage> server_webos_usage::authorize(const std::string & binding,
        const std::string & native_id, int inputs, int outputs, int & status) {
    status = 503;
#ifndef _WIN32
    const char * socket = std::getenv("WEBOS_USAGE_SOCKET");
    const char * directory = std::getenv("WEBOS_USAGE_DIRECTORY");
    if (!socket || !directory || inputs < 0 || outputs <= 0) {
        return {};
    }
    httplib::Client client(socket, 80);
    client.set_address_family(AF_UNIX);
    client.set_connection_timeout(2, 0);
    client.set_read_timeout(12, 0);
    const json grant = {{"binding", binding}, {"native", native_id}, {"inputs", inputs}, {"outputs", outputs}};
    const auto response = client.Post("/authorize", grant.dump(), "application/json");
    if (!response || response->status != 200) {
        if (response && (response->status == 402 || response->status == 409)) {
            status = response->status;
        }
        return {};
    }
    const auto body = json::parse(response->body, nullptr, false);
    if (!body.is_object()) {
        return {};
    }
    std::string attempt = body.value("execution", std::string());
    if (attempt.size() != 36 || attempt.find_first_not_of("0123456789abcdef-") != std::string::npos) {
        return {};
    }
    auto usage = std::make_shared<server_webos_usage>();
    usage->execution = attempt;
    usage->path = std::string(directory) + "/" + attempt;
    usage->publish("interrupted", false);
    status = 200;
    return usage;
#else
    (void) binding; (void) native_id; (void) inputs; (void) outputs;
    return {};
#endif
}

void server_webos_usage::publish(const char * outcome, bool terminal) {
#ifndef _WIN32
    const json counts = {{"resident", resident}, {"host_ram", ram}, {"local_disk", 0},
                         {"evaluated", fresh}, {"accepted", output}, {"unknown", 0}};
    const auto body = json({{"execution", execution}, {"counters", counts},
                            {"outcome", outcome}, {"terminal", terminal}}).dump();
    const auto temporary = path + ".new";
    int fd = open(temporary.c_str(), O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) {
        throw std::system_error(errno, std::generic_category(), "open usage checkpoint");
    }
    size_t done = 0;
    int failure = 0;
    while (done < body.size()) {
        const auto n = write(fd, body.data() + done, body.size() - done);
        if (n < 0 && errno == EINTR) { continue; }
        if (n <= 0) { failure = n < 0 ? errno : EIO; break; }
        done += size_t(n);
    }
    if (!failure && fsync(fd) != 0) { failure = errno; }
    if (close(fd) != 0 && !failure) { failure = errno; }
    if (!failure && rename(temporary.c_str(), path.c_str()) != 0) { failure = errno; }
    if (failure) {
        unlink(temporary.c_str());
        throw std::system_error(failure, std::generic_category(), "write usage checkpoint");
    }
    if (terminal) {
        const auto directory = path.substr(0,path.find_last_of('/'));
        const int dir = open(directory.c_str(), O_DIRECTORY | O_RDONLY | O_CLOEXEC);
        if (dir < 0) { throw std::system_error(errno, std::generic_category(), "open usage directory"); }
        const int sync_error = fsync(dir) == 0 ? 0 : errno;
        close(dir);
        if (sync_error) { throw std::system_error(sync_error, std::generic_category(), "sync usage directory"); }
    }
#else
    (void) outcome; (void) terminal;
#endif
}

void server_webos_usage::checkpoint(uint64_t cached, uint64_t evaluated, uint64_t accepted, bool restored_ram) {
    if (final) { return; }
    resident = restored_ram ? 0 : cached;
    ram = restored_ram ? cached : 0;
    fresh = evaluated;
    output = accepted;
    const auto now = std::chrono::steady_clock::now();
    if (now >= next_write) {
        next_write = now + std::chrono::seconds(1);
        try { publish("interrupted", false); }
        catch (const std::exception & error) { LOG_ERR("usage checkpoint: %s\n", error.what()); }
    }
}

void server_webos_usage::finish(const char * outcome) {
    if (final) { return; }
    try {
        publish(outcome, true);
        final = true;
    } catch (const std::exception & error) {
        LOG_ERR("usage completion: %s\n", error.what());
    }
}

server_webos_usage::~server_webos_usage() {
    if (!path.empty() && !final) { finish("interrupted"); }
}
