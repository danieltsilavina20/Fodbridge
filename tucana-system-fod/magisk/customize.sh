ui_print "- Installation Tucana System-Only FOD Fix (v1.1)"

SF_SRC="/system/bin/surfaceflinger"
SF_DST="$MODPATH/system/bin/surfaceflinger"
PATCHER="$MODPATH/bin/sf_fod_patcher"
LOG_FILE="/sdcard/tucana_fod_install.log"
[ -d /sdcard ] || LOG_FILE="$TMPDIR/tucana_fod_install.log"

if [ -f "$SF_SRC" ] && [ -f "$PATCHER" ]; then
  chmod 0755 "$PATCHER"
  mkdir -p "$MODPATH/system/bin"
  if "$PATCHER" "$SF_SRC" "$SF_DST" > "$LOG_FILE" 2>&1; then
    ui_print "- surfaceflinger patche (BLAST -> SurfaceView[UdfpsControllerOverlay])"
  else
    ui_print "! Patch surfaceflinger ignore (voir $LOG_FILE)"
    rm -f "$SF_DST"
  fi
else
  ui_print "! sf_fod_patcher ou $SF_SRC absent"
fi

rm -rf "$MODPATH/bin"

set_perm_recursive "$MODPATH" 0 0 0755 0644
set_perm "$MODPATH/post-fs-data.sh" 0 0 0755
if [ -f "$SF_DST" ]; then
  set_perm "$SF_DST" 0 2000 0755 u:object_r:surfaceflinger_exec:s0
  chcon --reference="$SF_SRC" "$SF_DST" 2>/dev/null || chcon u:object_r:surfaceflinger_exec:s0 "$SF_DST" 2>/dev/null || true
fi
