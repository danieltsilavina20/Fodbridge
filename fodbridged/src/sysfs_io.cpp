#include "sysfs_io.hpp"

#include <cerrno>
#include <cstring>
#include <ctime>
#include <dirent.h>
#include <fcntl.h>
#include <linux/input.h>
#include <poll.h>
#include <unistd.h>

namespace fod {

SysfsHandle::~SysfsHandle() {
    close_fd();
}

void SysfsHandle::close_fd() {
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
}

bool SysfsHandle::open_ro(const std::string& path, std::string& err_msg) {
    close_fd();
    int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        err_msg = "open_ro(" + path + "): " + std::strerror(errno);
        return false;
    }
    fd_ = fd;
    path_ = path;
    return true;
}

bool SysfsHandle::open_rw(const std::string& path, std::string& err_msg) {
    close_fd();
    int fd = ::open(path.c_str(), O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        // Fallback O_WRONLY for write-only sysfs nodes
        fd = ::open(path.c_str(), O_WRONLY | O_CLOEXEC);
    }
    if (fd < 0) {
        err_msg = "open_rw(" + path + "): " + std::strerror(errno);
        return false;
    }
    fd_ = fd;
    path_ = path;
    return true;
}

std::optional<std::string> SysfsHandle::read_text() const {
    if (fd_ < 0) {
        return std::nullopt;
    }
    char buf[128];
    ssize_t n = ::pread(fd_, buf, sizeof(buf) - 1, 0);
    if (n <= 0) {
        return std::nullopt;
    }
    buf[n] = '\0';
    return std::string(buf, static_cast<size_t>(n));
}

bool SysfsHandle::write_text(const std::string& val) const {
    if (fd_ < 0) {
        return false;
    }
    ssize_t n = ::pwrite(fd_, val.data(), val.size(), 0);
    if (n < 0 && (errno == ESPIPE || errno == EINVAL)) {
        if (::lseek(fd_, 0, SEEK_SET) == 0) {
            n = ::write(fd_, val.data(), val.size());
        }
    }
    return n == static_cast<ssize_t>(val.size());
}

TouchEventWatcher::~TouchEventWatcher() {
    close_fd();
}

void TouchEventWatcher::close_fd() {
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
}

namespace {

std::string read_small_file(const std::string& path) {
    int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return {};
    }
    char buf[128];
    ssize_t n = ::read(fd, buf, sizeof(buf) - 1);
    ::close(fd);
    if (n <= 0) {
        return {};
    }
    buf[n] = '\0';
    std::string s(buf, static_cast<size_t>(n));
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r')) {
        s.pop_back();
    }
    return s;
}

std::string find_fts_event_node() {
    DIR* dir = ::opendir("/sys/class/input");
    if (!dir) {
        return {};
    }
    std::string found;
    while (struct dirent* ent = ::readdir(dir)) {
        if (std::strncmp(ent->d_name, "event", 5) != 0) {
            continue;
        }
        std::string name_path = std::string("/sys/class/input/") + ent->d_name + "/device/name";
        std::string dev_name = read_small_file(name_path);
        if (dev_name.find("fts") != std::string::npos ||
            dev_name.find("FTS") != std::string::npos) {
            found = std::string("/dev/input/") + ent->d_name;
            break;
        }
    }
    ::closedir(dir);
    return found;
}

}  // namespace

bool TouchEventWatcher::open_fts(const std::string& preferred_dev, std::string& err_msg) {
    close_fd();
    std::string candidate = find_fts_event_node();
    if (candidate.empty()) {
        candidate = preferred_dev;
    }
    int fd = ::open(candidate.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0 && candidate != preferred_dev) {
        candidate = preferred_dev;
        fd = ::open(candidate.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    }
    if (fd < 0) {
        err_msg = "open(" + candidate + "): " + std::strerror(errno);
        return false;
    }
    fd_ = fd;
    dev_path_ = candidate;
    return true;
}

bool TouchEventWatcher::wait_and_drain(int timeout_ms) {
    if (fd_ < 0) {
        struct timespec ts {
            timeout_ms > 0 ? timeout_ms / 1000 : 0,
            timeout_ms > 0 ? (timeout_ms % 1000) * 1000000L : 10000000L
        };
        ::nanosleep(&ts, nullptr);
        return false;
    }

    struct pollfd pfd {};
    pfd.fd = fd_;
    pfd.events = POLLIN;

    int rc = ::poll(&pfd, 1, timeout_ms);
    if (rc <= 0 || (pfd.revents & POLLIN) == 0) {
        return false;
    }

    struct input_event evs[64];
    while (::read(fd_, evs, sizeof(evs)) > 0) {
        // Drain all pending input_event frames
    }
    return true;
}

uint64_t monotonic_ms() {
    struct timespec ts {};
    ::clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ull +
           static_cast<uint64_t>(ts.tv_nsec) / 1000000ull;
}

std::optional<FpSample> read_fp_state(const SysfsHandle& handle) {
    auto raw = handle.read_text();
    if (!raw) {
        return std::nullopt;
    }
    return parse_fp_state(*raw);
}

}  // namespace fod
