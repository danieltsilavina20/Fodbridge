#pragma once

#include <cstdint>
#include <optional>
#include <string>

#include "fod_logic.hpp"

namespace fod {

class SysfsHandle {
public:
    SysfsHandle() = default;
    ~SysfsHandle();

    SysfsHandle(const SysfsHandle&) = delete;
    SysfsHandle& operator=(const SysfsHandle&) = delete;

    bool open_ro(const std::string& path, std::string& err_msg);
    bool open_rw(const std::string& path, std::string& err_msg);
    void close_fd();

    bool is_open() const { return fd_ >= 0; }
    const std::string& path() const { return path_; }

    std::optional<std::string> read_text() const;
    bool write_text(const std::string& val) const;

private:
    int fd_ = -1;
    std::string path_;
};

class TouchEventWatcher {
public:
    TouchEventWatcher() = default;
    ~TouchEventWatcher();

    TouchEventWatcher(const TouchEventWatcher&) = delete;
    TouchEventWatcher& operator=(const TouchEventWatcher&) = delete;

    bool open_fts(const std::string& preferred_dev, std::string& err_msg);
    void close_fd();

    const std::string& device_path() const { return dev_path_; }
    bool is_open() const { return fd_ >= 0; }

    // Wait for input activity or timeout_ms (-1 = infinite). Returns true if events drained.
    bool wait_and_drain(int timeout_ms);

private:
    int fd_ = -1;
    std::string dev_path_;
};

enum class UdfpsOverlayState {
    ACTIVE = 0,
    INACTIVE,
    UNAVAILABLE,
};

uint64_t monotonic_ms();
std::optional<FpSample> read_fp_state(const SysfsHandle& handle);
UdfpsOverlayState check_udfps_overlay_active(int timeout_ms = 120);

}  // namespace fod
