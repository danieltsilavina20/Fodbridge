# fodbridged (`tucana` GSI FOD bridge)

Pont natif C++ (`arm64-v8a`, autonome sans dépendance `.so` vendor) conçu pour la GSI sur Xiaomi Mi Note 10 (`tucana`, `sm6150`).

## Contenu du projet

- `src/fod_logic.*` : parseur `fp_state`, validation géométrique `(540,1810)` rayon `160 px`, machine à états anti-rebond (`IDLE` / `PRESSED`) avec timeout de sécurité `5000 ms`, encodeur de payload.
- `src/hwbinder_client.*` : client raw `/dev/binderfs/hwbinder` (fallback `/dev/hwbinder`) sans lier `/vendor/lib64/*.so`, interrogeant `vendor.goodix.hardware.biometrics.fingerprint@2.1::IGoodixFingerprintDaemon/default` (`sendCommand` par défaut, `testCmd` uniquement si demandé explicitement).
- `src/sysfs_io.*` : watcher zéro-CPU via `poll()` sur `/dev/input/event*` (`fts`) + descripteurs persistants sur `fp_state` et `hbm`.
- `src/main.cpp` : modes `--probe` (test rapide) et daemon (`--mode sendcmd` par défaut, `--tx-code` configurable).
- `deploy/system/` : arborescence prête pour une intégration GSI `/system`-only (`system/bin/fodbridged`, `system/etc/init/`, désactivation `fps_hal.oppo/oplus.compat`, snippet `system_ext_sepolicy_append.cil`).
- `tests/test_fod_logic.cpp` : tests unitaires C++ exécutables sur hôte Linux.
- `.github/workflows/build.yml` : workflow GitHub Actions compilant le binaire `arm64-v8a` avec Android NDK r27c et publiant l'artifact `fodbridged-arm64-v8a`.

## 1. Compiler automatiquement sur GitHub Actions

1. Pousse ce dépôt sur GitHub (`main` ou `master`).
2. Va dans l'onglet **Actions** du dépôt GitHub.
3. Télécharge l'artifact **`fodbridged-arm64-v8a`** (contient `fodbridged`, `system/`, `magisk-test.sh`, `INSTALL_SYSTEM_ONLY.txt`).

## 2. Tester en direct sur la GSI (avant repack `/system`)

```sh
adb push fodbridged /data/local/tmp/fodbridged
adb push magisk-test.sh /data/local/tmp/magisk-test.sh
adb shell su -c "chmod 0755 /data/local/tmp/fodbridged /data/local/tmp/magisk-test.sh"

# Etape A : verification rapide hwbinder + HBM
adb shell su -c "/data/local/tmp/magisk-test.sh probe"

# Etape B : lancer en avant-plan pendant un enrolement dans Parametres > Empreinte
adb shell su -c "/data/local/tmp/magisk-test.sh daemon"
```

Dans un second terminal, surveille la réponse du HAL :
```sh
adb logcat | grep -iE "FODBRIDGE|goodixExtCmd|GF_HAL|FingerprintHal|onEnrollResult"
```
