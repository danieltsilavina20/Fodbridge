#pragma once

#include <cstdint>
#include <optional>
#include <string_view>
#include <vector>

namespace fod {

struct FpSample {
    int32_t x = 0;
    int32_t y = 0;
    int32_t state = 0;
};

struct FodGeometry {
    int32_t center_x = 540;
    int32_t center_y = 1810;
    int32_t radius_px = 160; // Wider than 95px so valid edges like (651,1797) pass
};

enum class Action {
    NONE = 0,
    SEND_DOWN,
    SEND_UP,
    TIMEOUT_UP,
};

struct Transition {
    Action action = Action::NONE;
    int32_t x = 0;
    int32_t y = 0;
};

enum class State {
    IDLE = 0,
    PRESSED,
};

class FodStateMachine {
public:
    explicit FodStateMachine(FodGeometry geom = {}, uint64_t timeout_ms = 5000);

    Transition step(const FpSample& sample, uint64_t now_ms);
    Transition check_timeout(uint64_t now_ms);
    void reset();

    State state() const { return state_; }
    bool is_latched() const { return latched_until_release_; }

private:
    FodGeometry geom_;
    uint64_t timeout_ms_;
    State state_ = State::IDLE;
    uint64_t pressed_since_ms_ = 0;
    bool latched_until_release_ = false;
};

enum class PayloadFormat {
    EMPTY = 0,
    U8_1,
    U32_1,
    U32_3,
    U32_4,
};

std::optional<FpSample> parse_fp_state(std::string_view raw);
bool is_within_fod_zone(int32_t x, int32_t y, const FodGeometry& geom);
std::vector<uint8_t> build_cmd_payload(uint32_t cmd_id,
                                       uint32_t param,
                                       int32_t x,
                                       int32_t y,
                                       PayloadFormat fmt);
std::optional<PayloadFormat> parse_payload_format(std::string_view name);
bool contains_udfps_overlay_layer(std::string_view sf_list_output);

}  // namespace fod
