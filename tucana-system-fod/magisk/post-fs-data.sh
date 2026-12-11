#!/system/bin/sh
# Force les proprietes persistantes meme si d'anciennes valeurs existent dans /data/property
resetprop -p persist.sys.hbmservice_support true
resetprop -p persist.sys.hbmservice_file /sys/devices/platform/soc/soc:qcom,dsi-display/hbm
resetprop -p persist.sys.udfps.custom true
resetprop -p persist.sys.phh.fod.xiaomi true

# Donne les droits d'ecriture system au noeud HBM (equivalent init.rc:1419)
HBM_NODE="/sys/devices/platform/soc/soc:qcom,dsi-display/hbm"
if [ -e "${HBM_NODE}" ]; then
    chown system:system "${HBM_NODE}" 2>/dev/null || true
    chmod 0664 "${HBM_NODE}" 2>/dev/null || true
fi

# Stoppe un eventuel ancien binaire fodbridged
pkill -9 fodbridged 2>/dev/null || true
