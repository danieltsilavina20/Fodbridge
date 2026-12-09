#!/system/bin/sh
set -eu

BASE_DIR="$(cd "$(dirname "$0")" && pwd)"
SYS_ROOT="${SYS_ROOT:-/system}"

OVERLAY_SRC="${BASE_DIR}/system/product/overlay/TucanaUdfpsOverlay.apk"
OVERLAY_DST="${SYS_ROOT}/product/overlay/TucanaUdfpsOverlay.apk"
BUILD_PROP="${SYS_ROOT}/product/etc/build.prop"
CIL_SRC="${BASE_DIR}/system/system_ext/etc/selinux/tucana_fod_append.cil"
CIL_DST="${SYS_ROOT}/system_ext/etc/selinux/system_ext_sepolicy.cil"

if [ ! -f "${OVERLAY_SRC}" ]; then
    echo "ERREUR: ${OVERLAY_SRC} introuvable" >&2
    exit 1
fi

echo "[1/3] Installation RRO ${OVERLAY_DST}..."
cp "${OVERLAY_SRC}" "${OVERLAY_DST}"
chmod 0644 "${OVERLAY_DST}"
chown 0:0 "${OVERLAY_DST}"
chcon u:object_r:system_file:s0 "${OVERLAY_DST}" 2>/dev/null || true

echo "[2/3] Mise a jour props UDFPS/HBM dans ${BUILD_PROP}..."
if [ -f "${BUILD_PROP}" ]; then
    cp "${BUILD_PROP}" "${BUILD_PROP}.bak"
    sed -i '/^persist\.sys\.hbmservice_file=/d;/^persist\.sys\.hbmservice_support=/d;/^persist\.sys\.udfps\.custom=/d' "${BUILD_PROP}"
    {
        echo "persist.sys.hbmservice_support=true"
        echo "persist.sys.hbmservice_file=/sys/devices/platform/soc/soc:qcom,dsi-display/hbm"
        echo "persist.sys.udfps.custom=true"
    } >> "${BUILD_PROP}"
    chmod 0644 "${BUILD_PROP}"
    chcon u:object_r:system_file:s0 "${BUILD_PROP}" 2>/dev/null || true
else
    echo "ATTENTION: ${BUILD_PROP} absent"
fi

echo "[3/3] Ajout regles CIL dans ${CIL_DST}..."
if [ -f "${CIL_DST}" ]; then
    cp "${CIL_DST}" "${CIL_DST}.bak"
    while IFS= read -r rule; do
        [ -z "${rule}" ] && continue
        if ! grep -Fq "${rule}" "${CIL_DST}"; then
            echo "${rule}" >> "${CIL_DST}"
        fi
    done < "${CIL_SRC}"
    chmod 0644 "${CIL_DST}"
    chcon u:object_r:sepolicy_file:s0 "${CIL_DST}" 2>/dev/null || true
else
    echo "ATTENTION: ${CIL_DST} absent"
fi

echo "Termine. Redemarre le telephone puis teste l'enregistrement d'empreinte."
