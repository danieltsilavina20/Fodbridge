#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace fod {

struct HwbinderStatus {
    bool ok = false;
    bool dead = false;
    int32_t err = 0;
    std::string message;
};

class HwbinderGoodixClient {
public:
    HwbinderGoodixClient() = default;
    ~HwbinderGoodixClient();

    HwbinderGoodixClient(const HwbinderGoodixClient&) = delete;
    HwbinderGoodixClient& operator=(const HwbinderGoodixClient&) = delete;

    bool connect(std::string& err_msg);
    void disconnect();
    bool is_connected() const { return fd_ >= 0 && daemon_handle_ != 0; }
    uint32_t daemon_handle() const { return daemon_handle_; }
    const std::string& device_path() const { return device_path_; }

    // IGoodixFingerprintDaemon@2.1::testCmd (transaction code 3, sync)
    HwbinderStatus test_cmd(uint32_t cmd_id, const std::vector<uint8_t>& payload);

    // IGoodixFingerprintDaemon@2.1::sendCommand (transaction code 4 par defaut, sync)
    static constexpr uint32_t kDefaultSendCommandTxCode = 4;
    HwbinderStatus send_command(uint32_t cmd_id,
                                const std::vector<uint8_t>& payload,
                                int32_t& out_hal_ret,
                                std::vector<uint8_t>& out_reply_vec,
                                uint32_t tx_code = kDefaultSendCommandTxCode);

private:
    int fd_ = -1;
    void* mmap_base_ = nullptr;
    size_t mmap_size_ = 128 * 1024;
    uint32_t daemon_handle_ = 0;
    std::string device_path_;

    bool open_binder(std::string& err_msg);
    bool acquire_handle(uint32_t handle);
    void release_handle(uint32_t handle);
    bool free_buffer(uint64_t ptr);
    bool lookup_service(const char* fqname, const char* instance, uint32_t& out_handle, std::string& err_msg);

    HwbinderStatus transact(uint32_t handle,
                            uint32_t code,
                            bool oneway,
                            const std::vector<uint8_t>& data,
                            const std::vector<uint64_t>& offsets,
                            uint64_t buffers_size,
                            std::vector<uint8_t>* out_reply_bytes,
                            uint64_t* out_reply_kernel_buf = nullptr);
};

}  // namespace fod
