#include "hwbinder_client.hpp"

#include <cerrno>
#include <cstring>
#include <deque>
#include <fcntl.h>
#include <linux/android/binder.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

namespace fod {

namespace {

constexpr const char* kServiceManagerIface = "android.hidl.manager@1.0::IServiceManager";
constexpr const char* kGoodixDaemonFqName = "vendor.goodix.hardware.biometrics.fingerprint@2.1::IGoodixFingerprintDaemon";
constexpr const char* kGoodixInstance = "default";

constexpr uint32_t kSmGetCode = 1;       // IServiceManager::get
constexpr uint32_t kTestCmdCode = 3;     // IGoodixFingerprintDaemon::testCmd
constexpr uint32_t kSendCommandCode = 4; // IGoodixFingerprintDaemon::sendCommand

constexpr uint32_t kTfOneWay = 0x01;

struct alignas(8) HidlBlob {
    uint64_t ptr = 0;
    uint32_t size = 0;
    uint8_t owns = 0;
    uint8_t pad[3] = {0, 0, 0};
};
static_assert(sizeof(HidlBlob) == 16, "HidlBlob must be 16 bytes");

uint64_t align8(uint64_t v) {
    return (v + 7ull) & ~7ull;
}

class HidlParcelBuilder {
public:
    void write_interface_token(const char* iface) {
        const size_t len = std::strlen(iface) + 1;
        const size_t padded = (len + 3u) & ~3u;
        const size_t off = data_.size();
        data_.resize(off + padded, 0);
        std::memcpy(data_.data() + off, iface, len);
    }

    void write_u32(uint32_t v) {
        const size_t off = data_.size();
        data_.resize(off + 4);
        std::memcpy(data_.data() + off, &v, 4);
    }

    void write_hidl_string(const std::string& s) {
        strings_.push_back(s);
        const std::string& stored = strings_.back();

        blobs_.push_back(HidlBlob{0, static_cast<uint32_t>(stored.size()), 0, {0, 0, 0}});
        const HidlBlob& blob = blobs_.back();

        const uint64_t parent_idx = offsets_.size();
        append_buffer_object(&blob, sizeof(HidlBlob), false, 0, 0);
        append_buffer_object(stored.c_str(), stored.size() + 1, true, parent_idx, 0);
    }

    void write_hidl_vec_u8(const std::vector<uint8_t>& vec) {
        vecs_.push_back(vec);
        const std::vector<uint8_t>& stored = vecs_.back();

        blobs_.push_back(HidlBlob{0, static_cast<uint32_t>(stored.size()), 0, {0, 0, 0}});
        const HidlBlob& blob = blobs_.back();

        const uint64_t parent_idx = offsets_.size();
        append_buffer_object(&blob, sizeof(HidlBlob), false, 0, 0);
        if (!stored.empty()) {
            append_buffer_object(stored.data(), stored.size(), true, parent_idx, 0);
        }
    }

    const std::vector<uint8_t>& data() const { return data_; }
    const std::vector<uint64_t>& offsets() const { return offsets_; }
    uint64_t buffers_size() const { return buffers_size_; }

private:
    std::vector<uint8_t> data_;
    std::vector<uint64_t> offsets_;
    uint64_t buffers_size_ = 0;
    std::deque<HidlBlob> blobs_;
    std::deque<std::string> strings_;
    std::deque<std::vector<uint8_t>> vecs_;

    void append_buffer_object(const void* ptr,
                              uint64_t length,
                              bool has_parent,
                              uint64_t parent_idx,
                              uint64_t parent_offset) {
        // Ensure 4-byte alignment (already maintained, guard explicitly)
        while (data_.size() % 4 != 0) {
            data_.push_back(0);
        }
        struct binder_buffer_object bbo {};
        bbo.hdr.type = BINDER_TYPE_PTR;
        bbo.flags = has_parent ? BINDER_BUFFER_FLAG_HAS_PARENT : 0;
        bbo.buffer = reinterpret_cast<binder_uintptr_t>(ptr);
        bbo.length = length;
        bbo.parent = parent_idx;
        bbo.parent_offset = parent_offset;

        const uint64_t obj_off = data_.size();
        offsets_.push_back(obj_off);
        data_.resize(obj_off + sizeof(bbo));
        std::memcpy(data_.data() + obj_off, &bbo, sizeof(bbo));
        buffers_size_ += align8(length);
    }
};

void append_cmd_u32(std::vector<uint8_t>& buf, uint32_t cmd) {
    const size_t off = buf.size();
    buf.resize(off + 4);
    std::memcpy(buf.data() + off, &cmd, 4);
}

template <typename T>
void append_cmd(std::vector<uint8_t>& buf, uint32_t cmd, const T& payload) {
    append_cmd_u32(buf, cmd);
    const size_t off = buf.size();
    buf.resize(off + sizeof(T));
    std::memcpy(buf.data() + off, &payload, sizeof(T));
}

int ioctl_retry(int fd, unsigned long req, void* arg) {
    int r = 0;
    do {
        r = ::ioctl(fd, req, arg);
    } while (r < 0 && errno == EINTR);
    return r;
}

}  // namespace

HwbinderGoodixClient::~HwbinderGoodixClient() {
    disconnect();
}

void HwbinderGoodixClient::disconnect() {
    if (fd_ >= 0 && daemon_handle_ != 0) {
        release_handle(daemon_handle_);
    }
    daemon_handle_ = 0;
    if (mmap_base_ && mmap_base_ != MAP_FAILED) {
        ::munmap(mmap_base_, mmap_size_);
    }
    mmap_base_ = nullptr;
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
}

bool HwbinderGoodixClient::open_binder(std::string& err_msg) {
    const char* candidates[] = {"/dev/binderfs/hwbinder", "/dev/hwbinder"};
    int last_errno = 0;
    for (const char* path : candidates) {
        int fd = ::open(path, O_RDWR | O_CLOEXEC);
        if (fd >= 0) {
            fd_ = fd;
            device_path_ = path;
            break;
        }
        last_errno = errno;
    }
    if (fd_ < 0) {
        err_msg = std::string("Impossible d'ouvrir hwbinder: ") + std::strerror(last_errno);
        return false;
    }

    struct binder_version vers {};
    if (ioctl_retry(fd_, BINDER_VERSION, &vers) < 0) {
        err_msg = std::string("BINDER_VERSION a echoue: ") + std::strerror(errno);
        disconnect();
        return false;
    }
    if (vers.protocol_version != BINDER_CURRENT_PROTOCOL_VERSION) {
        err_msg = "Version protocole binder incompatible: " + std::to_string(vers.protocol_version);
        disconnect();
        return false;
    }

    uint32_t max_threads = 2;
    (void)ioctl_retry(fd_, BINDER_SET_MAX_THREADS, &max_threads);

    mmap_base_ = ::mmap(nullptr, mmap_size_, PROT_READ, MAP_PRIVATE, fd_, 0);
    if (mmap_base_ == MAP_FAILED) {
        err_msg = std::string("mmap hwbinder a echoue: ") + std::strerror(errno);
        mmap_base_ = nullptr;
        disconnect();
        return false;
    }
    return true;
}

bool HwbinderGoodixClient::acquire_handle(uint32_t handle) {
    std::vector<uint8_t> wbuf;
    append_cmd(wbuf, BC_INCREFS, handle);
    append_cmd(wbuf, BC_ACQUIRE, handle);

    struct binder_write_read bwr {};
    bwr.write_size = wbuf.size();
    bwr.write_buffer = reinterpret_cast<binder_uintptr_t>(wbuf.data());
    return ioctl_retry(fd_, BINDER_WRITE_READ, &bwr) >= 0;
}

void HwbinderGoodixClient::release_handle(uint32_t handle) {
    std::vector<uint8_t> wbuf;
    append_cmd(wbuf, BC_RELEASE, handle);
    append_cmd(wbuf, BC_DECREFS, handle);

    struct binder_write_read bwr {};
    bwr.write_size = wbuf.size();
    bwr.write_buffer = reinterpret_cast<binder_uintptr_t>(wbuf.data());
    (void)ioctl_retry(fd_, BINDER_WRITE_READ, &bwr);
}

bool HwbinderGoodixClient::free_buffer(uint64_t ptr) {
    if (ptr == 0) {
        return true;
    }
    std::vector<uint8_t> wbuf;
    append_cmd(wbuf, BC_FREE_BUFFER, static_cast<binder_uintptr_t>(ptr));
    struct binder_write_read bwr {};
    bwr.write_size = wbuf.size();
    bwr.write_buffer = reinterpret_cast<binder_uintptr_t>(wbuf.data());
    return ioctl_retry(fd_, BINDER_WRITE_READ, &bwr) >= 0;
}

HwbinderStatus HwbinderGoodixClient::transact(uint32_t handle,
                                              uint32_t code,
                                              bool oneway,
                                              const std::vector<uint8_t>& data,
                                              const std::vector<uint64_t>& offsets,
                                              uint64_t buffers_size,
                                              std::vector<uint8_t>* out_reply_bytes,
                                              uint64_t* out_reply_kernel_buf) {
    if (out_reply_kernel_buf) {
        *out_reply_kernel_buf = 0;
    }
    HwbinderStatus st;
    if (fd_ < 0) {
        st.message = "hwbinder non connecte";
        return st;
    }

    struct binder_transaction_data_sg tr_sg {};
    tr_sg.transaction_data.target.handle = handle;
    tr_sg.transaction_data.cookie = 0;
    tr_sg.transaction_data.code = code;
    tr_sg.transaction_data.flags = oneway ? kTfOneWay : 0;
    tr_sg.transaction_data.data_size = data.size();
    tr_sg.transaction_data.offsets_size = offsets.size() * sizeof(binder_size_t);
    tr_sg.transaction_data.data.ptr.buffer = reinterpret_cast<binder_uintptr_t>(data.data());
    tr_sg.transaction_data.data.ptr.offsets =
        offsets.empty() ? 0 : reinterpret_cast<binder_uintptr_t>(offsets.data());
    tr_sg.buffers_size = buffers_size;

    std::vector<uint8_t> wbuf;
    if (buffers_size > 0) {
        append_cmd(wbuf, BC_TRANSACTION_SG, tr_sg);
    } else {
        append_cmd(wbuf, BC_TRANSACTION, tr_sg.transaction_data);
    }

    uint8_t rbuf[4096];
    bool pending_write = true;

    while (true) {
        struct binder_write_read bwr {};
        if (pending_write) {
            bwr.write_size = wbuf.size();
            bwr.write_buffer = reinterpret_cast<binder_uintptr_t>(wbuf.data());
        }
        bwr.read_size = sizeof(rbuf);
        bwr.read_buffer = reinterpret_cast<binder_uintptr_t>(rbuf);

        if (ioctl_retry(fd_, BINDER_WRITE_READ, &bwr) < 0) {
            st.err = errno;
            st.message = std::string("BINDER_WRITE_READ a echoue: ") + std::strerror(errno);
            return st;
        }
        pending_write = false;

        size_t pos = 0;
        while (pos + sizeof(uint32_t) <= bwr.read_consumed) {
            uint32_t cmd = 0;
            std::memcpy(&cmd, rbuf + pos, sizeof(cmd));
            pos += sizeof(cmd);

            switch (cmd) {
                case BR_NOOP:
                case BR_SPAWN_LOOPER:
                    break;

                case BR_TRANSACTION_COMPLETE:
                    if (oneway) {
                        st.ok = true;
                        return st;
                    }
                    break;

                case BR_REPLY: {
                    if (pos + sizeof(struct binder_transaction_data) > bwr.read_consumed) {
                        st.message = "BR_REPLY tronque";
                        return st;
                    }
                    struct binder_transaction_data reply {};
                    std::memcpy(&reply, rbuf + pos, sizeof(reply));
                    pos += sizeof(reply);

                    if (out_reply_bytes && reply.data_size > 0 && reply.data.ptr.buffer != 0) {
                        const uint8_t* ptr = reinterpret_cast<const uint8_t*>(reply.data.ptr.buffer);
                        out_reply_bytes->assign(ptr, ptr + reply.data_size);
                    }
                    if (out_reply_kernel_buf) {
                        *out_reply_kernel_buf = reply.data.ptr.buffer;
                    } else {
                        free_buffer(reply.data.ptr.buffer);
                    }
                    st.ok = true;
                    return st;
                }

                case BR_DEAD_REPLY:
                    st.dead = true;
                    st.message = "BR_DEAD_REPLY (service mort ou redemarre)";
                    return st;

                case BR_FAILED_REPLY: {
                    st.message = "BR_FAILED_REPLY";
#ifdef BINDER_GET_EXTENDED_ERROR
                    struct binder_extended_error ee {};
                    if (ioctl_retry(fd_, BINDER_GET_EXTENDED_ERROR, &ee) == 0) {
                        st.err = ee.param;
                        st.message += " (id=" + std::to_string(ee.id) +
                                      ", cmd=" + std::to_string(ee.command) +
                                      ", param=" + std::to_string(ee.param) + ")";
                    }
#endif
                    return st;
                }

                case BR_ERROR: {
                    int32_t err = 0;
                    if (pos + sizeof(err) <= bwr.read_consumed) {
                        std::memcpy(&err, rbuf + pos, sizeof(err));
                        pos += sizeof(err);
                    }
                    st.err = err;
                    st.message = "BR_ERROR: " + std::to_string(err);
                    return st;
                }

                case BR_INCREFS:
                case BR_ACQUIRE:
                case BR_RELEASE:
                case BR_DECREFS:
                    if (pos + sizeof(struct binder_ptr_cookie) <= bwr.read_consumed) {
                        pos += sizeof(struct binder_ptr_cookie);
                    }
                    break;

                default:
                    st.message = "Reponse binder inattendue: " + std::to_string(cmd);
                    return st;
            }
        }
    }
}

bool HwbinderGoodixClient::lookup_service(const char* fqname,
                                          const char* instance,
                                          uint32_t& out_handle,
                                          std::string& err_msg) {
    HidlParcelBuilder parcel;
    parcel.write_interface_token(kServiceManagerIface);
    parcel.write_hidl_string(fqname);
    parcel.write_hidl_string(instance);

    std::vector<uint8_t> reply;
    uint64_t reply_kernel_buf = 0;
    HwbinderStatus st = transact(0, kSmGetCode, false,
                                 parcel.data(), parcel.offsets(), parcel.buffers_size(),
                                 &reply, &reply_kernel_buf);
    if (!st.ok) {
        free_buffer(reply_kernel_buf);
        err_msg = "IServiceManager::get a echoue: " + st.message;
        return false;
    }

    if (reply.size() < 4) {
        free_buffer(reply_kernel_buf);
        err_msg = "Reponse IServiceManager::get trop courte (" + std::to_string(reply.size()) + "B)";
        return false;
    }

    int32_t hidl_status = 0;
    std::memcpy(&hidl_status, reply.data(), 4);
    if (hidl_status != 0) {
        free_buffer(reply_kernel_buf);
        err_msg = "IServiceManager::get status HIDL != 0 (" + std::to_string(hidl_status) + ")";
        return false;
    }

    if (reply.size() < 4 + sizeof(struct flat_binder_object)) {
        free_buffer(reply_kernel_buf);
        err_msg = "IServiceManager::get: aucun objet binder retourne (service absent ou refuse par SELinux)";
        return false;
    }

    struct flat_binder_object fbo {};
    std::memcpy(&fbo, reply.data() + 4, sizeof(fbo));
    if (fbo.hdr.type != BINDER_TYPE_HANDLE || fbo.handle == 0) {
        free_buffer(reply_kernel_buf);
        err_msg = "IServiceManager::get: service introuvable (type=" + std::to_string(fbo.hdr.type) +
                  ", handle=" + std::to_string(fbo.handle) + ")";
        return false;
    }

    // CRITIQUE: BC_INCREFS + BC_ACQUIRE DOIVENT preceder BC_FREE_BUFFER,
    // sinon le driver binder libere le handle temporaire lors du BC_FREE_BUFFER!
    bool acquired = acquire_handle(fbo.handle);
    free_buffer(reply_kernel_buf);
    if (!acquired) {
        err_msg = "Impossible d'acquerir le handle binder du service Goodix";
        return false;
    }

    out_handle = fbo.handle;
    return true;
}

bool HwbinderGoodixClient::connect(std::string& err_msg) {
    disconnect();
    if (!open_binder(err_msg)) {
        return false;
    }
    uint32_t handle = 0;
    if (!lookup_service(kGoodixDaemonFqName, kGoodixInstance, handle, err_msg)) {
        disconnect();
        return false;
    }
    daemon_handle_ = handle;
    return true;
}

HwbinderStatus HwbinderGoodixClient::test_cmd(uint32_t cmd_id, const std::vector<uint8_t>& payload) {
    if (!is_connected()) {
        return HwbinderStatus{false, false, 0, "Non connecte au daemon Goodix"};
    }
    HidlParcelBuilder parcel;
    parcel.write_interface_token(kGoodixDaemonFqName);
    parcel.write_u32(cmd_id);
    parcel.write_hidl_vec_u8(payload);

    std::vector<uint8_t> reply;
    uint64_t reply_kernel_buf = 0;
    HwbinderStatus st = transact(daemon_handle_, kTestCmdCode, false,
                                 parcel.data(), parcel.offsets(), parcel.buffers_size(),
                                 &reply, &reply_kernel_buf);
    free_buffer(reply_kernel_buf);
    if (!st.ok) {
        return st;
    }
    if (reply.size() >= 4) {
        int32_t hidl_status = 0;
        std::memcpy(&hidl_status, reply.data(), 4);
        if (hidl_status != 0) {
            st.ok = false;
            st.err = hidl_status;
            st.message = "testCmd status HIDL != 0 (" + std::to_string(hidl_status) + ")";
        }
    }
    return st;
}

HwbinderStatus HwbinderGoodixClient::send_command(uint32_t cmd_id,
                                                  const std::vector<uint8_t>& payload,
                                                  int32_t& out_hal_ret,
                                                  std::vector<uint8_t>& out_reply_vec,
                                                  uint32_t tx_code) {
    out_hal_ret = -1;
    out_reply_vec.clear();
    if (!is_connected()) {
        return HwbinderStatus{false, false, 0, "Non connecte au daemon Goodix"};
    }

    HidlParcelBuilder parcel;
    parcel.write_interface_token(kGoodixDaemonFqName);
    parcel.write_u32(cmd_id);
    parcel.write_hidl_vec_u8(payload);

    std::vector<uint8_t> reply;
    uint64_t reply_kernel_buf = 0;
    HwbinderStatus st = transact(daemon_handle_, tx_code, false,
                                 parcel.data(), parcel.offsets(), parcel.buffers_size(),
                                 &reply, &reply_kernel_buf);
    if (!st.ok) {
        free_buffer(reply_kernel_buf);
        return st;
    }

    if (reply.size() < 4) {
        free_buffer(reply_kernel_buf);
        st.ok = false;
        st.message = "Reponse sendCommand trop courte (" + std::to_string(reply.size()) + "B)";
        return st;
    }

    int32_t hidl_status = 0;
    std::memcpy(&hidl_status, reply.data(), 4);
    if (hidl_status != 0) {
        free_buffer(reply_kernel_buf);
        st.ok = false;
        st.err = hidl_status;
        st.message = "sendCommand status HIDL != 0 (" + std::to_string(hidl_status) + ")";
        return st;
    }

    if (reply.size() >= 8) {
        std::memcpy(&out_hal_ret, reply.data() + 4, 4);
    } else {
        out_hal_ret = 0;
    }

    if (reply.size() >= 8 + sizeof(struct binder_buffer_object)) {
        struct binder_buffer_object bbo {};
        std::memcpy(&bbo, reply.data() + 8, sizeof(bbo));
        if (bbo.hdr.type == BINDER_TYPE_PTR && bbo.buffer != 0 && bbo.length >= sizeof(HidlBlob)) {
            HidlBlob vec_hdr {};
            std::memcpy(&vec_hdr, reinterpret_cast<const void*>(bbo.buffer), sizeof(HidlBlob));
            if (vec_hdr.size > 0 && vec_hdr.size <= 4096 && vec_hdr.ptr != 0) {
                const uint8_t* vec_bytes = reinterpret_cast<const uint8_t*>(vec_hdr.ptr);
                out_reply_vec.assign(vec_bytes, vec_bytes + vec_hdr.size);
            }
        }
    }
    free_buffer(reply_kernel_buf);
    return st;
}

}  // namespace fod
