#!/bin/bash
# Builds KeyExchangeGo.xcframework, the Go standard library code that
# SwiftKeyExchange calls on macOS versions whose CryptoKit lacks a feature.
#
#     scripts/build-go-library.sh                      # from keyexchange/v2 at $KEYEXCHANGE_VERSION
#     KEYEXCHANGE_DIR=~/src/keyexchange scripts/build-go-library.sh   # from a local checkout
#
# It builds github.com/imclaren/keyexchange/v2/swiftbridge with Go 1.26,
# the last Go that supports macOS 12, as a static library for Apple silicon
# and for Intel, both for macOS 12.0 or later. It writes
# build/KeyExchangeGo.xcframework and build/KeyExchangeGo.xcframework.zip,
# and prints the checksum that Package.swift needs for the zip.
set -euo pipefail

GO_VERSION="${GO_VERSION:-go1.26.11}"
KEYEXCHANGE_VERSION="${KEYEXCHANGE_VERSION:-v2.0.0}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$ROOT/build"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

if [ -n "${KEYEXCHANGE_DIR:-}" ]; then
    SRC="$KEYEXCHANGE_DIR/v2"
else
    GOTOOLCHAIN="$GO_VERSION" go mod download "github.com/imclaren/keyexchange/v2@$KEYEXCHANGE_VERSION"
    SRC="$(GOTOOLCHAIN="$GO_VERSION" go env GOMODCACHE)/github.com/imclaren/keyexchange/v2@$KEYEXCHANGE_VERSION"
fi
echo "Building from $SRC with $GO_VERSION"

for arch in arm64 amd64; do
    clang_arch=$([ "$arch" = amd64 ] && echo x86_64 || echo arm64)
    (cd "$SRC" && GOTOOLCHAIN="$GO_VERSION" CGO_ENABLED=1 GOOS=darwin GOARCH="$arch" \
        CC="clang -arch $clang_arch" \
        CGO_CFLAGS="-mmacosx-version-min=12.0" CGO_LDFLAGS="-mmacosx-version-min=12.0" \
        go build -trimpath -buildmode=c-archive -o "$WORK/$arch/libkeyexchange.a" ./swiftbridge)
done

mkdir -p "$WORK/lib" "$WORK/Headers"
lipo -create "$WORK/arm64/libkeyexchange.a" "$WORK/amd64/libkeyexchange.a" -output "$WORK/lib/libkeyexchange.a"
cp "$WORK/arm64/libkeyexchange.h" "$WORK/Headers/"
cat > "$WORK/Headers/module.modulemap" <<'MAP'
module KeyExchangeGo {
    header "libkeyexchange.h"
    export *
}
MAP

rm -rf "$OUT/KeyExchangeGo.xcframework" "$OUT/KeyExchangeGo.xcframework.zip"
mkdir -p "$OUT"
xcodebuild -create-xcframework -library "$WORK/lib/libkeyexchange.a" -headers "$WORK/Headers" \
    -output "$OUT/KeyExchangeGo.xcframework" >/dev/null
(cd "$OUT" && zip -qrX KeyExchangeGo.xcframework.zip KeyExchangeGo.xcframework)
echo "Wrote $OUT/KeyExchangeGo.xcframework and $OUT/KeyExchangeGo.xcframework.zip"
echo "checksum: $(swift package compute-checksum "$OUT/KeyExchangeGo.xcframework.zip")"
