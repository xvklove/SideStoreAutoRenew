#!/bin/sh
set -eu
# Builds the no-jailbreak injected IPAs on a macOS runner (or locally).
# The tweak dylib is compiled once for arm64 and injected into:
#   SideStore.ipa                       (SideStore app binary)
#   LiveContainer.ipa                   (LiveProcess guest loader)
#   LiveContainer+SideStore.ipa         (LiveProcess guest loader)
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
out=${SRA_IPA_OUT:-$root/ipa-out}
work=${SRA_IPA_WORK:-$(mktemp -d "${TMPDIR:-/tmp}/sra-ipa-work.XXXXXX")}
cleanup() {
  if [ "${SRA_IPA_KEEP:-0}" != 1 ]; then rm -rf -- "${work:?}"; fi
}
trap cleanup EXIT
mkdir -p "$out" "$work"
build_id=${SRA_IPA_BUILD_ID:-$(date -u +%Y%m%d%H%M%S)}

sra_clang() {
  if [ "$(uname -s)" = Darwin ] && command -v xcrun >/dev/null 2>&1; then
    xcrun --sdk iphoneos clang "$@"
  else
    clang "$@"
  fi
}

# ldid when available, otherwise macOS codesign ad-hoc (the sideloader
# re-signs the whole IPA with the user's certificate anyway).
if command -v ldid >/dev/null 2>&1; then
  sra_sign() { ldid -S "$1"; }
  signer_args="--ldid ldid"
elif command -v codesign >/dev/null 2>&1; then
  sra_sign() { codesign --force --sign - "$1" >/dev/null 2>&1; }
  signer_args="--codesign codesign"
else
  echo "no signing tool (ldid or codesign) found" >&2
  exit 1
fi

dylib="$work/SRAAutoRenew.dylib"
sra_clang -arch arm64 -miphoneos-version-min=15.0 -fobjc-arc -fmodules -fblocks \
  -fvisibility=hidden -Wall -Wextra -Wno-unused-parameter -Werror=unguarded-availability-new \
  -Os -g -dynamiclib -I "$root/Sources" "-DAPELIN_BUILD_ID=\"$build_id\"" \
  -install_name @executable_path/Frameworks/SRAAutoRenew.dylib \
  "$root/Sources/SRAInject.m" -framework Foundation -o "$dylib"
sra_sign "$dylib"

fetch() {
  url=$1 dest=$2
  if [ ! -f "$dest" ]; then
    echo "downloading $url"
    curl -fsSL --retry 3 -o "$dest" "$url"
  fi
}

SIDESTORE_URL=${SRA_SIDESTORE_IPA_URL:-https://github.com/SideStore/SideStore/releases/download/0.7.0-alpha/SideStore.ipa}
LIVECONTAINER_URL=${SRA_LIVECONTAINER_IPA_URL:-https://github.com/LiveContainer/LiveContainer/releases/download/3.8.0/LiveContainer.ipa}
LIVECONTAINER_SIDESTORE_URL=${SRA_LIVECONTAINER_SIDESTORE_IPA_URL:-https://github.com/LiveContainer/LiveContainer/releases/download/3.8.0/LiveContainer%2BSideStore.ipa}
fetch "$SIDESTORE_URL" "$work/SideStore.ipa"
fetch "$LIVECONTAINER_URL" "$work/LiveContainer.ipa"
fetch "$LIVECONTAINER_SIDESTORE_URL" "$work/LiveContainer+SideStore.ipa"

inject() {
  # shellcheck disable=SC2086
  python3 "$root/ipa/ipa_tool.py" inject \
    --input "$1" --output "$out/$2" \
    --binary "$3" --dylib "$dylib" --dylib-destination "$4" \
    --load-path "@executable_path/Frameworks/SRAAutoRenew.dylib" $signer_args
}

inject "$work/SideStore.ipa" "SideStoreAutoRenew-SideStore.ipa" \
  "Payload/SideStore.app/SideStore" "Payload/SideStore.app/Frameworks/SRAAutoRenew.dylib"
inject "$work/LiveContainer.ipa" "SideStoreAutoRenew-LiveContainer.ipa" \
  "Payload/LiveContainer.app/PlugIns/LiveProcess.appex/LiveProcess" \
  "Payload/LiveContainer.app/PlugIns/LiveProcess.appex/Frameworks/SRAAutoRenew.dylib"
inject "$work/LiveContainer+SideStore.ipa" "SideStoreAutoRenew-LiveContainer+SideStore.ipa" \
  "Payload/LiveContainer.app/PlugIns/LiveProcess.appex/LiveProcess" \
  "Payload/LiveContainer.app/PlugIns/LiveProcess.appex/Frameworks/SRAAutoRenew.dylib"

python3 - "$out" <<'PY'
import hashlib, os, sys
out = sys.argv[1]
for name in sorted(os.listdir(out)):
    if not name.endswith(".ipa"):
        continue
    path = os.path.join(out, name)
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    line = "%s  %s\n" % (digest.hexdigest(), name)
    with open(path + ".sha256", "w") as handle:
        handle.write(line)
    print(line.strip())
PY
