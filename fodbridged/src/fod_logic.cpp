#include "fod_logic.hpp"

#include <charconv>
#include <cctype>

namespace fod {

namespace {

std::string_view trim(std::string_view sv) {
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front()))) {
        sv.remove_prefix(1);
    }
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.back()))) {
        sv.remove_suffix(1);
    }
    return sv;
}

bool parse_i32(std::string_view sv, int32_t& out) {
    sv = trim(sv);
    if (sv.empty()) {
        return false;
    }
    const char* begin = sv.data();
    const char* end = sv.data() + sv.size();
    auto [ptr, ec] = std::from_chars(begin, end, out, 10);
    return ec == std::errc{} && ptr == end;
}

void append_le32(std::vector<uint8_t>& buf, uint32_t v) {
    buf.push_back(static_cast<uint8_t>(v & 0xFFu));
    buf.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
    buf.push_back(static_cast<uint8_t>((v >> 16) & 0xFFu));
    buf.push_back(static_cast<uint8_t>((v >> 24) & 0xFFu));
}

}  // namespace

std::optional<FpSample> parse_fp_state(std::string_view raw) {
    raw = trim(raw);
    if (raw.empty()) {
        return std::nullopt;
    }

    size_t c1 = raw.find(',');
    if (c1 == std::string_view::npos) {
        return std::nullopt;
    }
    size_t c2 = raw.find(',', c1 + 1);
    if (c2 == std::string_view::npos) {
        return std::nullopt;
    }
    if (raw.find(',', c2 + 1) != std::string_view::npos) {
        return std::nullopt;
    }

    FpSample s;
    if (!parse_i32(raw.substr(0, c1), s.x)) {
        return std::nullopt;
    }
    if (!parse_i32(raw.substr(c1 + 1, c2 - c1 - 1), s.y)) {
        return std::nullopt;
    }
    if (!parse_i32(raw.substr(c2 + 1), s.state)) {
        return std::nullopt;
    }
    return s;
}

bool is_within_fod_zone(int32_t x, int32_t y, const FodGeometry& geom) {
    if (geom.radius_px <= 0) {
        return true;
    }
    const int64_t dx = static_cast<int64_t>(x) - geom.center_x;
    const int64_t dy = static_cast<int64_t>(y) - geom.center_y;
    const int64_t r = static_cast<int64_t>(geom.radius_px);
    return (dx * dx + dy * dy) <= (r * r);
}

FodStateMachine::FodStateMachine(FodGeometry geom, uint64_t timeout_ms)
    : geom_(geom), timeout_ms_(timeout_ms) {}

Transition FodStateMachine::step(const FpSample& sample, uint64_t now_ms) {
    if (sample.state == 0) {
        latched_until_release_ = false;
        if (state_ == State::PRESSED) {
            state_ = State::IDLE;
            pressed_since_ms_ = 0;
            return Transition{Action::SEND_UP, 0, 0};
        }
        return Transition{};
    }

    if (sample.state == 1) {
        if (state_ == State::IDLE) {
            if (latched_until_release_) {
                return Transition{};
            }
            if (is_within_fod_zone(sample.x, sample.y, geom_)) {
                state_ = State::PRESSED;
                pressed_since_ms_ = now_ms;
                return Transition{Action::SEND_DOWN, sample.x, sample.y};
            }
            return Transition{};
        }

        // state_ == State::PRESSED
        if (timeout_ms_ > 0 && now_ms >= pressed_since_ms_ &&
            (now_ms - pressed_since_ms_) >= timeout_ms_) {
            state_ = State::IDLE;
            pressed_since_ms_ = 0;
            latched_until_release_ = true;
            return Transition{Action::TIMEOUT_UP, 0, 0};
        }
    }

    return Transition{};
}

Transition FodStateMachine::check_timeout(uint64_t now_ms) {
    if (state_ == State::PRESSED && timeout_ms_ > 0 && now_ms >= pressed_since_ms_ &&
        (now_ms - pressed_since_ms_) >= timeout_ms_) {
        state_ = State::IDLE;
        pressed_since_ms_ = 0;
        latched_until_release_ = true;
        return Transition{Action::TIMEOUT_UP, 0, 0};
    }
    return Transition{};
}

void FodStateMachine::reset() {
    state_ = State::IDLE;
    pressed_since_ms_ = 0;
    latched_until_release_ = false;
}

std::vector<uint8_t> build_cmd_payload(uint32_t cmd_id,
                                       uint32_t param,
                                       int32_t x,
                                       int32_t y,
                                       PayloadFormat fmt) {
    std::vector<uint8_t> out;
    switch (fmt) {
        case PayloadFormat::EMPTY:
            break;
        case PayloadFormat::U8_1:
            out.push_back(static_cast<uint8_t>(param & 0xFFu));
            break;
        case PayloadFormat::U32_1:
            append_le32(out, param);
            break;
        case PayloadFormat::U32_3:
            append_le32(out, param);
            append_le32(out, static_cast<uint32_t>(x));
            append_le32(out, static_cast<uint32_t>(y));
            break;
        case PayloadFormat::U32_4:
            append_le32(out, cmd_id);
            append_le32(out, param);
            append_le32(out, static_cast<uint32_t>(x));
            append_le32(out, static_cast<uint32_t>(y));
            break;
    }
    return out;
}

std::optional<PayloadFormat> parse_payload_format(std::string_view name) {
    if (name == "empty") return PayloadFormat::EMPTY;
    if (name == "u8_1") return PayloadFormat::U8_1;
    if (name == "u32_1") return PayloadFormat::U32_1;
    if (name == "u32_3") return PayloadFormat::U32_3;
    if (name == "u32_4") return PayloadFormat::U32_4;
    return std::nullopt;
}

bool contains_udfps_overlay_layer(std::string_view sf_list_output) {
    return sf_list_output.find("UdfpsControllerOverlay") != std::string_view::npos ||
           sf_list_output.find("UdfpsTouchOverlay") != std::string_view::npos ||
           sf_list_output.find("BiometricPrompt") != std::string_view::npos;
}

}  // namespace fod
