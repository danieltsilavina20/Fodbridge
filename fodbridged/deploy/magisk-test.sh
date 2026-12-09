#!/system/bin/sh
# Script de test en direct sous su (sans modifier system/vendor)
# Usage: sh magisk-test.sh [probe|daemon]

BIN="/data/local/tmp/fodbridged"
MODE="${1:-probe}"

if [ ! -x "$BIN" ]; then
    echo "Binaire introuvable ou non executable: $BIN"
    exit 1
fi

if [ "$MODE" = "probe" ]; then
    echo "=== Lancement probe (lance un enrolement en parallele si besoin) ==="
    "$BIN" --probe --cmd 10 --verbose
    echo "=== Logcat HAL Goodix ==="
    logcat -d -t 50 | grep -iE "FODBRIDGE|goodixExtCmd|GF_HAL|FingerprintHal|onAcquired|onEnrollResult"
elif [ "$MODE" = "daemon" ]; then
    echo "=== Lancement daemon en avant-plan (Ctrl+C pour arreter proprement) ==="
    "$BIN" --cmd 10 --mode both --param-format u32_3 --radius 160 --verbose
else
    echo "Usage: $0 [probe|daemon]"
    exit 2
fi
