#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="${1:-${SCRIPT_DIR}/dist-system}"
SDK_ROOT="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-/usr/local/lib/android/sdk}}"

if [[ ! -d "${SDK_ROOT}" ]]; then
  echo "Android SDK introuvable dans ANDROID_HOME/ANDROID_SDK_ROOT (${SDK_ROOT})" >&2
  exit 1
fi

BUILD_TOOLS_DIR="$(ls -d "${SDK_ROOT}"/build-tools/* 2>/dev/null | sort -V | tail -n 1)"
PLATFORM_JAR="$(ls "${SDK_ROOT}"/platforms/android-*/android.jar 2>/dev/null | sort -V | tail -n 1)"

if [[ -z "${BUILD_TOOLS_DIR}" || ! -x "${BUILD_TOOLS_DIR}/aapt2" ]]; then
  echo "aapt2 introuvable dans ${SDK_ROOT}/build-tools" >&2
  exit 1
fi
if [[ -z "${PLATFORM_JAR}" || ! -f "${PLATFORM_JAR}" ]]; then
  echo "android.jar introuvable dans ${SDK_ROOT}/platforms" >&2
  exit 1
fi

PLATFORM_DIR="$(dirname "${PLATFORM_JAR}")"
SDK_VER="$(basename "${PLATFORM_DIR}" | sed 's/[^0-9]*//g')"
SDK_VER="${SDK_VER:-35}"

AAPT2="${BUILD_TOOLS_DIR}/aapt2"
ZIPALIGN="${BUILD_TOOLS_DIR}/zipalign"
APKSIGNER="${BUILD_TOOLS_DIR}/apksigner"

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "${WORK_DIR}"' EXIT

"${AAPT2}" compile --dir "${SCRIPT_DIR}/overlay/res" -o "${WORK_DIR}/compiled.zip"
"${AAPT2}" link \
  -I "${PLATFORM_JAR}" \
  --min-sdk-version 30 \
  --target-sdk-version "${SDK_VER}" \
  --manifest "${SCRIPT_DIR}/overlay/AndroidManifest.xml" \
  -o "${WORK_DIR}/unsigned.apk" \
  "${WORK_DIR}/compiled.zip"

"${ZIPALIGN}" -p -f 4 "${WORK_DIR}/unsigned.apk" "${WORK_DIR}/aligned.apk"

keytool -genkeypair -v \
  -keystore "${WORK_DIR}/rro.keystore" \
  -storepass android -keypass android \
  -alias rrokey -keyalg RSA -keysize 2048 -validity 10000 \
  -dname "CN=TucanaRRO,O=Android,C=US" >/dev/null 2>&1

mkdir -p \
  "${OUT_DIR}/system/product/overlay" \
  "${OUT_DIR}/system/system_ext/etc/selinux"

"${APKSIGNER}" sign \
  --ks "${WORK_DIR}/rro.keystore" \
  --ks-pass pass:android \
  --key-pass pass:android \
  --ks-key-alias rrokey \
  --out "${OUT_DIR}/system/product/overlay/TucanaUdfpsOverlay.apk" \
  "${WORK_DIR}/aligned.apk"

"${APKSIGNER}" verify "${OUT_DIR}/system/product/overlay/TucanaUdfpsOverlay.apk"

cp "${SCRIPT_DIR}/system_ext/etc/selinux/tucana_fod_append.cil" \
   "${OUT_DIR}/system/system_ext/etc/selinux/tucana_fod_append.cil"
cp "${SCRIPT_DIR}/install_system_only.sh" "${OUT_DIR}/install_system_only.sh"
chmod +x "${OUT_DIR}/install_system_only.sh"

# Stage du module Magisk propre (pret a zipper sans fichiers inutiles)
MAGISK_STAGE="${OUT_DIR}/magisk-module"
rm -rf "${MAGISK_STAGE}"
mkdir -p "${MAGISK_STAGE}/system/product/overlay"
cp -r "${SCRIPT_DIR}/magisk/." "${MAGISK_STAGE}/"
cp "${OUT_DIR}/system/product/overlay/TucanaUdfpsOverlay.apk" \
   "${MAGISK_STAGE}/system/product/overlay/TucanaUdfpsOverlay.apk"
if [[ -n "${SF_PATCHER_BIN:-}" && -f "${SF_PATCHER_BIN}" ]]; then
  mkdir -p "${MAGISK_STAGE}/bin"
  cp "${SF_PATCHER_BIN}" "${MAGISK_STAGE}/bin/sf_fod_patcher"
  chmod +x "${MAGISK_STAGE}/bin/sf_fod_patcher"
fi
chmod +x "${MAGISK_STAGE}/post-fs-data.sh" "${MAGISK_STAGE}/META-INF/com/google/android/update-binary"

MAGISK_ZIP="$(cd "${OUT_DIR}" && pwd)/tucana-system-fod-magisk.zip"
python3 - "${MAGISK_STAGE}" "${MAGISK_ZIP}" <<'PY'
import os, sys, zipfile
stage, out_zip = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(out_zip, "w", zipfile.ZIP_DEFLATED) as zf:
    for root, _, files in os.walk(stage):
        for fn in sorted(files):
            full = os.path.join(root, fn)
            rel = os.path.relpath(full, stage)
            zf.write(full, rel)
PY

echo "Module Magisk pret dans: ${MAGISK_STAGE} et ${MAGISK_ZIP}"
ls -lh "${OUT_DIR}/system/product/overlay/TucanaUdfpsOverlay.apk" "${MAGISK_ZIP}"
