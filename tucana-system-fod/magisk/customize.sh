ui_print "- Installation Tucana System-Only FOD Fix (v1.4)"

PATCHER="$MODPATH/bin/sf_fod_patcher"
LOG_FILE="/sdcard/tucana_fod_install.log"
[ -d /sdcard ] || LOG_FILE="$TMPDIR/tucana_fod_install.log"
: > "$LOG_FILE"

PATCHED_COUNT=0
PATCHED_BINS=""
PATCHED_LIBS=""
HWC_FLAG=""

if [ -f "/vendor/lib64/hw/hwcomposer.qcom.so" ]; then
  HWC_FLAG="--hwc /vendor/lib64/hw/hwcomposer.qcom.so"
fi

patch_target() {
  SRC="$1"
  REL="$2"
  KIND="$3"
  [ -f "$SRC" ] || return 0

  DST="$MODPATH$REL"
  mkdir -p "$(dirname "$DST")"
  "$PATCHER" $HWC_FLAG "$SRC" "$DST" >> "$LOG_FILE" 2>&1
  RC=$?
  if [ "$RC" -eq 11 ]; then
    cp -f "$SRC" "$DST"
  fi
  if { [ "$RC" -eq 0 ] || [ "$RC" -eq 11 ]; } && [ -f "$DST" ]; then
    PATCHED_COUNT=$((PATCHED_COUNT + 1))
    ui_print "- Patche ($RC): $SRC"
    if [ "$KIND" = "bin" ]; then
      PATCHED_BINS="$PATCHED_BINS $REL"
    else
      PATCHED_LIBS="$PATCHED_LIBS $REL"
    fi
  else
    rm -f "$DST"
    rmdir "$(dirname "$DST")" 2>/dev/null || true
    rmdir "$MODPATH/system/lib64" 2>/dev/null || true
    rmdir "$MODPATH/system/bin" 2>/dev/null || true
    rmdir "$MODPATH/system/system_ext/lib64" 2>/dev/null || true
    rmdir "$MODPATH/system/system_ext/bin" 2>/dev/null || true
    rmdir "$MODPATH/system/system_ext" 2>/dev/null || true
  fi
}

if [ -f "$PATCHER" ]; then
  chmod 0755 "$PATCHER"
  "$PATCHER" --inspect-only \
    /vendor/lib64/hw/hwcomposer.qcom.so \
    /vendor/lib64/libsdmcore.so \
    /vendor/lib64/libudfpshandler.so >> "$LOG_FILE" 2>&1 || true

  patch_target "/system/bin/surfaceflinger" "/system/bin/surfaceflinger" "bin"
  patch_target "/system/lib64/libsurfaceflinger.so" "/system/lib64/libsurfaceflinger.so" "lib"
  patch_target "/system/lib64/libcompositionengine.so" "/system/lib64/libcompositionengine.so" "lib"
  patch_target "/system/lib64/libsurfaceflinger_common.so" "/system/lib64/libsurfaceflinger_common.so" "lib"
  patch_target "/system/system_ext/bin/surfaceflinger" "/system/system_ext/bin/surfaceflinger" "bin"
  patch_target "/system/system_ext/lib64/libsurfaceflinger.so" "/system/system_ext/lib64/libsurfaceflinger.so" "lib"
  patch_target "/system/system_ext/lib64/libcompositionengine.so" "/system/system_ext/lib64/libcompositionengine.so" "lib"
else
  ui_print "! sf_fod_patcher absent"
fi

if [ "$PATCHED_COUNT" -eq 0 ]; then
  ui_print "! Aucun binaire SurfaceFlinger patche (journal: $LOG_FILE)"
else
  ui_print "- Journal complet: $LOG_FILE"
fi

rm -rf "$MODPATH/bin"

set_perm_recursive "$MODPATH" 0 0 0755 0644
set_perm "$MODPATH/post-fs-data.sh" 0 0 0755

for REL in $PATCHED_BINS; do
  DST="$MODPATH$REL"
  if [ -f "$DST" ]; then
    set_perm "$DST" 0 2000 0755 u:object_r:surfaceflinger_exec:s0
    chcon --reference="$REL" "$DST" 2>/dev/null || chcon u:object_r:surfaceflinger_exec:s0 "$DST" 2>/dev/null || true
  fi
done

for REL in $PATCHED_LIBS; do
  DST="$MODPATH$REL"
  if [ -f "$DST" ]; then
    set_perm "$DST" 0 0 0644 u:object_r:system_lib_file:s0
    chcon --reference="$REL" "$DST" 2>/dev/null || chcon u:object_r:system_lib_file:s0 "$DST" 2>/dev/null || true
  fi
done
