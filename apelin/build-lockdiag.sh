#!/bin/sh
set -eu
: "${APELIN_PACKAGE_DIR:?}" "${APELIN_PROJECT_ROOT:?}" "${APELIN_BOOTSTRAP:?}"
: "${APELIN_ARCHITECTURE:?}" "${APELIN_BUILD_ID:?}" "${TMPDIR:?}" "${SDKROOT:?}"
: "${APELIN_PREFIX?}"
case "$APELIN_BOOTSTRAP" in roothide|rootless) ;; *) exit 1 ;; esac
stage="$(mktemp -d "${TMPDIR:?}lockdiag.XXXXXX")"
trap 'rm -rf -- "${stage:?}"' EXIT
library="$stage$APELIN_PREFIX/Library/MobileSubstrate/DynamicLibraries"
mkdir -p "$library" "$stage/DEBIAN" "$stage/slices"
for arch in arm64 arm64e; do
  xcrun --sdk iphoneos clang -arch "$arch" -miphoneos-version-min=16.0 -fvisibility=hidden -Wall -Wextra -Werror -Os -dynamiclib "-DAPELIN_BUILD_ID=\"$APELIN_BUILD_ID\"" Sources/SRALockdownDiagnostic.m -L "Vendor/$APELIN_BOOTSTRAP" -lsubstrate -install_name @rpath/SRALockdownDiagnostic.dylib -o "$stage/slices/$arch.dylib"
done
lipo -create "$stage/slices/arm64.dylib" "$stage/slices/arm64e.dylib" -output "$library/SRALockdownDiagnostic.dylib"
lipo "$library/SRALockdownDiagnostic.dylib" -verify_arch arm64 arm64e
ldid -S "$library/SRALockdownDiagnostic.dylib"
cat > "$library/SRALockdownDiagnostic.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>Filter</key><dict><key>Executables</key><array><string>lockdownd</string></array></dict></dict></plist>
PLIST
cat > "$stage/DEBIAN/control" <<CONTROL
Package: com.xx.autosidestore.lockdiag
Name: SideStore Lockdown Observer (Temporary)
Version: 0.1.0
Architecture: $APELIN_ARCHITECTURE
Description: Temporary bounded TCP peer PID observation; does not change results.
Maintainer: xx
Author: xx
Section: Development
Depends: firmware (>= 16.0), mobilesubstrate
CONTROL
rm -rf -- "${stage:?}/slices"
find "$stage" -type d -exec chmod 0755 {} \;
find "$stage" -type f -exec chmod 0644 {} \;
chmod 0755 "$library/SRALockdownDiagnostic.dylib"
dpkg-deb -b --root-owner-group "$stage" "$APELIN_PACKAGE_DIR/"
