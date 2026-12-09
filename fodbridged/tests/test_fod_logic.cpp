#include "fod_logic.hpp"

#include <cassert>
#include <iostream>
#include <vector>

using namespace fod;

namespace {

void test_parse_fp_state() {
    auto a = parse_fp_state("548,1845,1\n");
    assert(a.has_value());
    assert(a->x == 548 && a->y == 1845 && a->state == 1);

    auto b = parse_fp_state("  651, 1797, 0 \r\n");
    assert(b.has_value());
    assert(b->x == 651 && b->y == 1797 && b->state == 0);

    assert(!parse_fp_state("").has_value());
    assert(!parse_fp_state("548,1845").has_value());
    assert(!parse_fp_state("548,1845,1,2").has_value());
    assert(!parse_fp_state("abc,1845,1").has_value());
}

void test_geometry() {
    FodGeometry g{540, 1810, 160};
    assert(is_within_fod_zone(540, 1810, g));
    assert(is_within_fod_zone(548, 1845, g));
    // Observed in real GSI fp_state logs (outside strict 445..635 box!)
    assert(is_within_fod_zone(651, 1797, g));
    // Far outside zone
    assert(!is_within_fod_zone(100, 200, g));
    // radius <= 0 accepts any coordinate
    FodGeometry open_g{540, 1810, 0};
    assert(is_within_fod_zone(100, 200, open_g));
}

void test_state_machine_debounce_and_timeout() {
    FodStateMachine sm(FodGeometry{540, 1810, 160}, 5000);

    // Idle ignores state=0
    auto t = sm.step(FpSample{540, 1810, 0}, 100);
    assert(t.action == Action::NONE);

    // Ignore touch far outside sensor
    t = sm.step(FpSample{100, 100, 1}, 120);
    assert(t.action == Action::NONE);
    assert(sm.state() == State::IDLE);

    // First valid press triggers SEND_DOWN
    t = sm.step(FpSample{548, 1845, 1}, 200);
    assert(t.action == Action::SEND_DOWN);
    assert(t.x == 548 && t.y == 1845);
    assert(sm.state() == State::PRESSED);

    // Subsequent held frames do NOT re-trigger SEND_DOWN
    t = sm.step(FpSample{550, 1846, 1}, 250);
    assert(t.action == Action::NONE);

    // Release triggers SEND_UP
    t = sm.step(FpSample{550, 1846, 0}, 600);
    assert(t.action == Action::SEND_UP);
    assert(sm.state() == State::IDLE);

    // Press again -> timeout at +5000ms
    t = sm.step(FpSample{651, 1797, 1}, 1000);
    assert(t.action == Action::SEND_DOWN);
    t = sm.check_timeout(5999);
    assert(t.action == Action::NONE);
    t = sm.check_timeout(6000);
    assert(t.action == Action::TIMEOUT_UP);
    assert(sm.state() == State::IDLE);
    assert(sm.is_latched());

    // Still holding after timeout must NOT re-trigger until released
    t = sm.step(FpSample{651, 1797, 1}, 6050);
    assert(t.action == Action::NONE);

    // Release clears latch without extra UP
    t = sm.step(FpSample{651, 1797, 0}, 6100);
    assert(t.action == Action::NONE);
    assert(!sm.is_latched());

    // Next press works normally
    t = sm.step(FpSample{540, 1810, 1}, 6200);
    assert(t.action == Action::SEND_DOWN);
}

void test_payload_builder() {
    auto empty = build_cmd_payload(10, 1, 548, 1845, PayloadFormat::EMPTY);
    assert(empty.empty());

    auto u8 = build_cmd_payload(10, 1, 548, 1845, PayloadFormat::U8_1);
    assert(u8 == (std::vector<uint8_t>{1}));

    auto u32_1 = build_cmd_payload(10, 1, 548, 1845, PayloadFormat::U32_1);
    assert(u32_1 == (std::vector<uint8_t>{1, 0, 0, 0}));

    auto u32_3 = build_cmd_payload(10, 1, 548, 1845, PayloadFormat::U32_3);
    assert(u32_3.size() == 12);
    // 548 = 0x0224, 1845 = 0x0735
    assert(u32_3[0] == 1 && u32_3[4] == 0x24 && u32_3[5] == 0x02 &&
           u32_3[8] == 0x35 && u32_3[9] == 0x07);

    auto u32_4 = build_cmd_payload(10, 1, 548, 1845, PayloadFormat::U32_4);
    assert(u32_4.size() == 16);
    assert(u32_4[0] == 10 && u32_4[4] == 1);
}

void test_udfps_overlay_matcher() {
    assert(contains_udfps_overlay_layer("SurfaceView[UdfpsControllerOverlay]#123\n"));
    assert(contains_udfps_overlay_layer("UdfpsTouchOverlay#45\n"));
    assert(contains_udfps_overlay_layer("BiometricPrompt#12\n"));
    assert(!contains_udfps_overlay_layer("com.android.chrome/com.google.android.apps.chrome.Main#99\n"));
    assert(!contains_udfps_overlay_layer(""));
}

}  // namespace

int main() {
    test_parse_fp_state();
    test_geometry();
    test_state_machine_debounce_and_timeout();
    test_payload_builder();
    test_udfps_overlay_matcher();
    std::cout << "All fod_logic unit tests passed.\n";
    return 0;
}
