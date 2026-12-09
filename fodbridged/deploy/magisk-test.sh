#!/system/bin/sh
# Script de test en direct sous su (avant repack GSI /system)
# Usage: sh magisk-test.sh [probe|daemon]

BIN="/data/local/tmp/fodbridged"
MODE="${1:-probe}"

if [ ! -x "$BIN" ]; then
    echo "Binaire introuvable ou non executable: $BIN"
    exit 1
fi

if [ "$MODE" = "probe" ]; then
    echo "=== Lancement probe (mode sendcmd sans testCmd) ==="
    echo "SELinux context: $(id -Z 2>/dev/null || true)"
    "$BIN" --probe --cmd 10 --mode sendcmd --verbose
    echo "=== Logcat HAL Goodix ==="
    logcat -d | grep -iE "FODBRIDGE|goodixExtCmd|GF_HAL|FingerprintHal|onAcquired|onEnrollResult" | tail -n 60
    echo "=== Kernel binder / AVC ==="
    dmesg | grep -iE "binder|avc|goodix|fingerprint" | tail -n 40
elif [ "$MODE" = "daemon" ]; then
    echo "=== Lancement daemon sendcmd en avant-plan (Ctrl+C pour arreter proprement) ==="
    "$BIN" --cmd 10 --mode sendcmd --param-format u32_3 --radius 160 --verbose
else
    echo "Usage: $0 [probe|daemon]"
    exit 2
fi
