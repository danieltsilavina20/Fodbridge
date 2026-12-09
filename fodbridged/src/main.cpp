#include "fod_logic.hpp"
#include "hwbinder_client.hpp"
#include "sysfs_io.hpp"

#include <atomic>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>

#define LOG_STDOUT(fmt, ...)                                         \
    do {                                                             \
        std::fprintf(stdout, "FODBRIDGE: " fmt "\n", ##__VA_ARGS__); \
        std::fflush(stdout);                                         \
    } while (0)
#ifdef __ANDROID__
#include <android/log.h>
#define LOG_TAG "FODBRIDGE"
#define LOGI(fmt, ...)                                                   \
    do {                                                                 \
        __android_log_print(ANDROID_LOG_INFO, LOG_TAG, fmt, ##__VA_ARGS__); \
        std::fprintf(stdout, "FODBRIDGE: " fmt "\n", ##__VA_ARGS__);     \
        std::fflush(stdout);                                             \
    } while (0)
#define LOGE(fmt, ...)                                                    \
    do {                                                                  \
        __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, fmt, ##__VA_ARGS__); \
        std::fprintf(stderr, "FODBRIDGE ERR: " fmt "\n", ##__VA_ARGS__);  \
        std::fflush(stderr);                                              \
    } while (0)
#else
#define LOGI(fmt, ...) LOG_STDOUT(fmt, ##__VA_ARGS__)
#define LOGE(fmt, ...)                                                  \
    do {                                                                \
        std::fprintf(stderr, "FODBRIDGE ERR: " fmt "\n", ##__VA_ARGS__); \
        std::fflush(stderr);                                            \
    } while (0)
#endif

namespace {

constexpr const char* kDefaultFpStatePath = "/sys/class/touch/tp_dev/fp_state";
constexpr const char* kDefaultHbmPath = "/sys/devices/platform/soc/soc:qcom,dsi-display/hbm";
constexpr const char* kDefaultFodUiPath = "/sys/devices/platform/soc/soc:qcom,dsi-display/fod_ui";
constexpr const char* kDefaultEventPath = "/dev/input/event4";

std::atomic<bool> g_running{true};

void handle_signal(int) {
    g_running.store(false);
}

enum class HidMethod {
    TEST_CMD = 0,
    SEND_CMD,
    BOTH,
    NONE,
};

struct Config {
    bool probe_mode = false;
    bool dry_run = false;
    bool hbm_only = false;
    bool require_udfps = true;
    bool verbose = false;

    uint32_t cmd_id = 10;
    uint32_t tx_code = fod::HwbinderGoodixClient::kDefaultSendCommandTxCode;
    uint32_t down_param = 1;
    uint32_t up_param = 0;
    fod::PayloadFormat payload_fmt = fod::PayloadFormat::U32_3;
    HidMethod hidl_method = HidMethod::SEND_CMD;

    fod::FodGeometry geom{};
    uint64_t timeout_ms = 5000;
    int poll_interval_ms = 10;

    std::string fp_state_path = kDefaultFpStatePath;
    std::string hbm_path = kDefaultHbmPath;
    std::string fod_ui_path = kDefaultFodUiPath;
    std::string event_path = kDefaultEventPath;
};

void print_usage(const char* argv0) {
    std::printf(
        "Usage: %s [options]\n"
        "\n"
        "Modes:\n"
        "  (defaut)              Lance le daemon event-driven (poll fts + fp_state + HBM + HIDL)\n"
        "  --probe               Mode diagnostic rapide: connecte hwbinder, teste HBM & HIDL selon --mode\n"
        "\n"
        "Options:\n"
        "  --cmd <id>            cmdId HIDL (defaut: 10)\n"
        "  --tx-code <n>         Code transaction HIDL pour sendCommand (defaut: 4)\n"
        "  --mode <m>            sendcmd | testcmd | both | none (defaut: sendcmd)\n"
        "  --param-format <fmt>  empty | u8_1 | u32_1 | u32_3 | u32_4 (defaut: u32_3)\n"
        "  --center <x,y>        Centre capteur FOD (defaut: 540,1810)\n"
        "  --radius <px>         Rayon tolerance en px, 0=tout accepter (defaut: 160)\n"
        "  --timeout <ms>        Timeout securite HBM (defaut: 5000)\n"
        "  --require-udfps       Exige UdfpsControllerOverlay actif avant HBM (defaut: actif)\n"
        "  --no-udfps-check      Desactive la verification SurfaceFlinger (force HBM sur toute touche)\n"
        "  --hbm-only            N'envoie pas de HIDL, pilote seulement /sys/.../hbm\n"
        "  --dry-run             N'ecrit pas dans hbm et n'envoie pas de HIDL\n"
        "  --verbose             Log detaille de chaque lecture\n"
        "  --help                Affiche cette aide\n",
        argv0);
}

bool parse_args(int argc, char** argv, Config& cfg) {
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        auto need_val = [&](const char* opt) -> const char* {
            if (i + 1 >= argc) {
                LOGE("Option %s requiert une valeur", opt);
                return nullptr;
            }
            return argv[++i];
        };

        if (arg == "--help" || arg == "-h") {
            print_usage(argv[0]);
            std::exit(0);
        } else if (arg == "--probe") {
            cfg.probe_mode = true;
        } else if (arg == "--dry-run") {
            cfg.dry_run = true;
        } else if (arg == "--hbm-only") {
            cfg.hbm_only = true;
            cfg.hidl_method = HidMethod::NONE;
        } else if (arg == "--require-udfps") {
            cfg.require_udfps = true;
        } else if (arg == "--no-udfps-check") {
            cfg.require_udfps = false;
        } else if (arg == "--verbose" || arg == "-v") {
            cfg.verbose = true;
        } else if (arg == "--cmd") {
            const char* v = need_val("--cmd");
            if (!v) return false;
            cfg.cmd_id = static_cast<uint32_t>(std::strtoul(v, nullptr, 0));
        } else if (arg == "--tx-code") {
            const char* v = need_val("--tx-code");
            if (!v) return false;
            cfg.tx_code = static_cast<uint32_t>(std::strtoul(v, nullptr, 0));
        } else if (arg == "--mode") {
            const char* v = need_val("--mode");
            if (!v) return false;
            std::string m = v;
            if (m == "testcmd") cfg.hidl_method = HidMethod::TEST_CMD;
            else if (m == "sendcmd") cfg.hidl_method = HidMethod::SEND_CMD;
            else if (m == "both") cfg.hidl_method = HidMethod::BOTH;
            else if (m == "none") cfg.hidl_method = HidMethod::NONE;
            else {
                LOGE("Mode inconnu: %s", v);
                return false;
            }
        } else if (arg == "--param-format") {
            const char* v = need_val("--param-format");
            if (!v) return false;
            auto pf = fod::parse_payload_format(v);
            if (!pf) {
                LOGE("Format inconnu: %s", v);
                return false;
            }
            cfg.payload_fmt = *pf;
        } else if (arg == "--center") {
            const char* v = need_val("--center");
            if (!v) return false;
            int32_t cx = 0, cy = 0;
            if (std::sscanf(v, "%d,%d", &cx, &cy) != 2) {
                LOGE("Format --center invalide (attendu x,y): %s", v);
                return false;
            }
            cfg.geom.center_x = cx;
            cfg.geom.center_y = cy;
        } else if (arg == "--radius") {
            const char* v = need_val("--radius");
            if (!v) return false;
            cfg.geom.radius_px = static_cast<int32_t>(std::strtol(v, nullptr, 10));
        } else if (arg == "--timeout") {
            const char* v = need_val("--timeout");
            if (!v) return false;
            cfg.timeout_ms = static_cast<uint64_t>(std::strtoull(v, nullptr, 10));
        } else {
            LOGE("Argument inconnu: %s", arg.c_str());
            return false;
        }
    }
    return true;
}

void ensure_connected(fod::HwbinderGoodixClient& client, const Config& cfg) {
    if (cfg.dry_run || cfg.hidl_method == HidMethod::NONE || client.is_connected()) {
        return;
    }
    std::string err;
    if (client.connect(err)) {
        LOGI("Connecte a IGoodixFingerprintDaemon/default via %s (handle=%u)",
             client.device_path().c_str(), client.daemon_handle());
    } else {
        LOGE("Connexion hwbinder echouee: %s", err.c_str());
    }
}

void dispatch_goodix(fod::HwbinderGoodixClient& client,
                     const Config& cfg,
                     uint32_t param,
                     int32_t x,
                     int32_t y) {
    if (cfg.dry_run || cfg.hidl_method == HidMethod::NONE) {
        return;
    }
    ensure_connected(client, cfg);
    if (!client.is_connected()) {
        return;
    }

    auto payload = fod::build_cmd_payload(cfg.cmd_id, param, x, y, cfg.payload_fmt);
    static int hidl_err_count = 0;

    if (cfg.hidl_method == HidMethod::TEST_CMD || cfg.hidl_method == HidMethod::BOTH) {
        auto st = client.test_cmd(cfg.cmd_id, payload);
        if (!st.ok) {
            if (hidl_err_count < 6) {
                LOGE("testCmd(%u, %zuB) echec: %s", cfg.cmd_id, payload.size(), st.message.c_str());
            } else if (cfg.verbose) {
                LOG_STDOUT("ERR testCmd(%u, %zuB) echec: %s", cfg.cmd_id, payload.size(), st.message.c_str());
            }
            ++hidl_err_count;
            if (st.dead) client.disconnect();
        } else {
            hidl_err_count = 0;
            if (cfg.verbose) {
                LOG_STDOUT("testCmd(%u, %zuB) OK", cfg.cmd_id, payload.size());
            }
        }
    }

    if (cfg.hidl_method == HidMethod::SEND_CMD || cfg.hidl_method == HidMethod::BOTH) {
        int32_t hal_ret = -1;
        std::vector<uint8_t> reply_vec;
        auto st = client.send_command(cfg.cmd_id, payload, hal_ret, reply_vec, cfg.tx_code);
        if (!st.ok) {
            if (hidl_err_count < 6) {
                LOGE("sendCommand(%u, %zuB, tx=%u) echec: %s",
                     cfg.cmd_id, payload.size(), cfg.tx_code, st.message.c_str());
            } else if (cfg.verbose) {
                LOG_STDOUT("ERR sendCommand(%u, %zuB, tx=%u) echec: %s",
                           cfg.cmd_id, payload.size(), cfg.tx_code, st.message.c_str());
            }
            ++hidl_err_count;
            if (st.dead) client.disconnect();
        } else {
            hidl_err_count = 0;
            if (cfg.verbose) {
                LOG_STDOUT("sendCommand(%u, %zuB, tx=%u) OK -> hal_ret=%d reply_bytes=%zu",
                           cfg.cmd_id, payload.size(), cfg.tx_code, hal_ret, reply_vec.size());
            }
        }
    }
}

int run_probe(const Config& cfg) {
    LOGI("=== MODE PROBE ===");

    fod::SysfsHandle fp_state, hbm, fod_ui;
    std::string err;
    if (fp_state.open_ro(cfg.fp_state_path, err)) {
        auto raw = fp_state.read_text();
        LOGI("fp_state (%s): %s", cfg.fp_state_path.c_str(), raw ? raw->c_str() : "<err>");
    } else {
        LOGE("%s", err.c_str());
    }

    if (fod_ui.open_ro(cfg.fod_ui_path, err)) {
        auto raw = fod_ui.read_text();
        LOGI("fod_ui (%s): %s", cfg.fod_ui_path.c_str(), raw ? raw->c_str() : "<err>");
    }

    if (hbm.open_rw(cfg.hbm_path, err)) {
        auto before = hbm.read_text();
        LOGI("hbm (%s) avant: %s", cfg.hbm_path.c_str(), before ? before->c_str() : "<err>");
        if (!cfg.dry_run) {
            bool w1 = hbm.write_text("1");
            ::usleep(100000);
            auto mid = hbm.read_text();
            auto ui_mid = fod_ui.read_text();
            bool w0 = hbm.write_text("0");
            LOGI("hbm write 1->0: w1=%d hbm_mid=%s fod_ui_mid=%s w0=%d",
                 w1 ? 1 : 0,
                 mid ? mid->c_str() : "?",
                 ui_mid ? ui_mid->c_str() : "?",
                 w0 ? 1 : 0);
        }
    } else {
        LOGE("%s", err.c_str());
    }

    fod::TouchEventWatcher touch;
    if (touch.open_fts(cfg.event_path, err)) {
        LOGI("Tactile fts detecte sur: %s", touch.device_path().c_str());
    } else {
        LOGE("Tactile fts non ouvert: %s", err.c_str());
    }

    if (cfg.hidl_method == HidMethod::NONE) {
        LOGI("HIDL ignore (--hbm-only / --mode none)");
        return 0;
    }

    fod::HwbinderGoodixClient client;
    if (!client.connect(err)) {
        LOGE("hwbinder connect echec: %s", err.c_str());
        return 1;
    }
    LOGI("hwbinder connecte via %s -> IGoodixFingerprintDaemon/default handle=%u",
         client.device_path().c_str(), client.daemon_handle());

    const fod::PayloadFormat formats[] = {
        fod::PayloadFormat::U32_3,
        fod::PayloadFormat::U32_4,
        fod::PayloadFormat::U32_1,
        fod::PayloadFormat::U8_1,
        fod::PayloadFormat::EMPTY,
    };
    const char* fmt_names[] = {"u32_3", "u32_4", "u32_1", "u8_1", "empty"};
    const bool do_test = (cfg.hidl_method == HidMethod::TEST_CMD || cfg.hidl_method == HidMethod::BOTH);
    const bool do_send = (cfg.hidl_method == HidMethod::SEND_CMD || cfg.hidl_method == HidMethod::BOTH);

    for (size_t i = 0; i < 5; ++i) {
        if (!client.is_connected()) {
            ::usleep(300000);
            if (!client.connect(err)) {
                LOGE("Reconnexion hwbinder echouee apres crash HAL: %s", err.c_str());
                break;
            }
        }
        auto payload = fod::build_cmd_payload(
            cfg.cmd_id, cfg.down_param, cfg.geom.center_x, cfg.geom.center_y, formats[i]);

        std::string test_str = "skip";
        if (do_test) {
            auto st_t = client.test_cmd(cfg.cmd_id, payload);
            test_str = st_t.ok ? "OK" : st_t.message;
            if (st_t.dead) client.disconnect();
        }

        std::string send_str = "skip";
        int32_t ret = -1;
        std::vector<uint8_t> rvec;
        if (do_send && client.is_connected()) {
            auto st_s = client.send_command(cfg.cmd_id, payload, ret, rvec, cfg.tx_code);
            send_str = st_s.ok ? "OK" : st_s.message;
            if (st_s.dead) client.disconnect();
        }

        auto ui_after = fod_ui.read_text();
        LOGI("Probe cmd=%u tx=%u fmt=%s (%zuB) -> testCmd:%s | sendCommand:%s (ret=%d, reply=%zuB) fod_ui=%s",
             cfg.cmd_id, cfg.tx_code, fmt_names[i], payload.size(),
             test_str.c_str(), send_str.c_str(), ret, rvec.size(),
             ui_after ? ui_after->c_str() : "?");
    }

    LOGI("Probe termine. Verifie logcat -d | grep -iE 'goodixExtCmd|GF_HAL|FingerprintHal'");
    return 0;
}

int run_daemon(const Config& cfg) {
    fod::SysfsHandle fp_state, hbm, fod_ui;
    std::string err;

    if (!fp_state.open_ro(cfg.fp_state_path, err)) {
        LOGE("Echec ouverture fp_state: %s", err.c_str());
        return 1;
    }
    if (!cfg.dry_run && !hbm.open_rw(cfg.hbm_path, err)) {
        LOGE("Echec ouverture hbm: %s", err.c_str());
        return 1;
    }
    if (cfg.verbose) {
        (void)fod_ui.open_ro(cfg.fod_ui_path, err);
    }

    fod::TouchEventWatcher touch;
    if (!touch.open_fts(cfg.event_path, err)) {
        LOGE("Attention, fallback polling sans event fd (%s)", err.c_str());
    } else {
        LOGI("Watcher tactile actif sur %s", touch.device_path().c_str());
    }

    fod::HwbinderGoodixClient client;
    ensure_connected(client, cfg);

    // Garantir HBM=0 au demarrage
    if (!cfg.dry_run) {
        (void)hbm.write_text("0");
    }

    fod::FodStateMachine sm(cfg.geom, cfg.timeout_ms);
    LOGI("Daemon pret (center=%d,%d radius=%d cmd=%u tx=%u mode=%d require_udfps=%d timeout=%llums)",
         cfg.geom.center_x, cfg.geom.center_y, cfg.geom.radius_px,
         cfg.cmd_id, cfg.tx_code, static_cast<int>(cfg.hidl_method),
         cfg.require_udfps ? 1 : 0,
         static_cast<unsigned long long>(cfg.timeout_ms));

    bool has_last_sample = false;
    fod::FpSample last_sample{};
    bool session_active = false;
    bool logged_udfps_unavail = false;

    while (g_running.load()) {
        // Quand IDLE + event fd dispo: blocage 0% CPU (-1 ms), sinon poll 25ms pour surveiller timeout
        const int wait_ms = (!touch.is_open()) ? cfg.poll_interval_ms
                            : (sm.state() == fod::State::PRESSED ? 25 : 1000);
        (void)touch.wait_and_drain(wait_ms);

        if (!g_running.load()) {
            break;
        }

        const uint64_t now = fod::monotonic_ms();
        auto sample = fod::read_fp_state(fp_state);
        fod::Transition tr{};
        if (sample) {
            if (cfg.verbose &&
                (!has_last_sample || sample->x != last_sample.x ||
                 sample->y != last_sample.y || sample->state != last_sample.state)) {
                LOG_STDOUT("fp_state x=%d y=%d state=%d", sample->x, sample->y, sample->state);
                last_sample = *sample;
                has_last_sample = true;
            }
            tr = sm.step(*sample, now);
        } else {
            tr = sm.check_timeout(now);
        }

        if (tr.action == fod::Action::SEND_DOWN) {
            if (cfg.require_udfps) {
                auto ustate = fod::check_udfps_overlay_active(120);
                if (ustate == fod::UdfpsOverlayState::INACTIVE) {
                    if (cfg.verbose) {
                        LOG_STDOUT("Touche x=%d y=%d ignoree (overlay UDFPS absent)", tr.x, tr.y);
                    }
                    session_active = false;
                    continue;
                }
                if (ustate == fod::UdfpsOverlayState::UNAVAILABLE) {
                    if (!logged_udfps_unavail) {
                        LOGE("Verification SurfaceFlinger indisponible (utilise --no-udfps-check pour forcer)");
                        logged_udfps_unavail = true;
                    }
                    session_active = false;
                    continue;
                }
            }
            session_active = true;
            LOGI("DOWN x=%d y=%d -> HBM 1 + cmd=%u,%u", tr.x, tr.y, cfg.cmd_id, cfg.down_param);
            if (!cfg.dry_run) {
                (void)hbm.write_text("1");
            }
            dispatch_goodix(client, cfg, cfg.down_param, tr.x, tr.y);
            if (cfg.verbose && fod_ui.is_open()) {
                auto ui_now = fod_ui.read_text();
                std::string ui_clean = ui_now ? *ui_now : "?";
                while (!ui_clean.empty() && (ui_clean.back() == '\n' || ui_clean.back() == '\r')) {
                    ui_clean.pop_back();
                }
                LOG_STDOUT("fod_ui apres DOWN = %s", ui_clean.c_str());
            }
        } else if (tr.action == fod::Action::SEND_UP || tr.action == fod::Action::TIMEOUT_UP) {
            if (!session_active) {
                continue;
            }
            session_active = false;
            LOGI("%s -> HBM 0 + cmd=%u,%u",
                 tr.action == fod::Action::TIMEOUT_UP ? "TIMEOUT" : "UP",
                 cfg.cmd_id, cfg.up_param);
            dispatch_goodix(client, cfg, cfg.up_param, 0, 0);
            if (!cfg.dry_run) {
                (void)hbm.write_text("0");
            }
        }
    }

    if (session_active) {
        dispatch_goodix(client, cfg, cfg.up_param, 0, 0);
    }
    if (!cfg.dry_run && hbm.is_open()) {
        (void)hbm.write_text("0");
    }
    LOGI("Arret propre (HBM remis a 0)");
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    Config cfg;
    if (!parse_args(argc, argv, cfg)) {
        return 2;
    }

    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    if (cfg.probe_mode) {
        return run_probe(cfg);
    }
    return run_daemon(cfg);
}
