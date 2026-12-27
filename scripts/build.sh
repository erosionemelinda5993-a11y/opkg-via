#!/bin/bash
# Build opkg-via for all Entware architectures and package ipks + delivery ZIP.
# Usage: scripts/build.sh [zip-output-dir]
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$(pwd)"
GO="${GO:-go}"
VERSION="${VERSION:-0.4.0}"; VERSION="${VERSION#v}"
ZIP_DIR="${1:-$ROOT/dist}"
mkdir -p "$ROOT/dist" "$ZIP_DIR"

build_one() {
    local entware_arch="$1" goarch="$2" gomips="${3:-}"
    echo "=== $entware_arch (GOARCH=$goarch GOMIPS=$gomips) ==="
    local stage="$ROOT/build/$entware_arch"
    rm -rf "$stage"
    mkdir -p "$stage/ipk/opt/bin" "$stage/ipk/opt/etc/init.d" \
             "$stage/ipk/opt/etc/opkg-via" "$stage/ipk/CONTROL"
    CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" GOMIPS="$gomips" \
        "$GO" build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o "$stage/ipk/opt/bin/opkg-via" .
    chmod 755 "$stage/ipk/opt/bin/opkg-via"
    cp entware/init.d/S99opkg-via "$stage/ipk/opt/etc/init.d/"
    chmod 755 "$stage/ipk/opt/etc/init.d/S99opkg-via"

    cat > "$stage/ipk/CONTROL/control" <<EOF
Package: opkg-via
Version: ${VERSION}
Section: net
Architecture: ${entware_arch}
Maintainer: opkg-via
Description: Entware 借道更新 - temporary egress interface selection for opkg
 Offline-installable Entware plugin with Web UI. Pick a network interface
 (or local proxy) for one opkg update/install/upgrade operation only;
 egress returns to system default automatically afterwards.
 Zero dependencies, static binary, embedded CA bundle.
EOF
    : > "$stage/ipk/CONTROL/conffiles"
    cp entware/control/preinst entware/control/postinst entware/control/prerm \
        "$stage/ipk/CONTROL/"
    chmod 755 "$stage/ipk/CONTROL/preinst" "$stage/ipk/CONTROL/postinst" \
        "$stage/ipk/CONTROL/prerm"

    # Normalize directory modes so build-host permissions do not leak
    # into the ipk and change /opt permissions on the router.
    find "$stage/ipk/opt" -type d -exec chmod 0755 {} + -exec chmod g-s {} +
    echo "2.0" > "$stage/ipk/debian-binary"
    (cd "$stage/ipk/CONTROL" && tar --format=ustar --numeric-owner --owner=0 --group=0 \
        -czf "$stage/ipk/control.tar.gz" control conffiles preinst postinst prerm)
    (cd "$stage/ipk" && tar --format=ustar --numeric-owner --owner=0 --group=0 \
        -czf "$stage/ipk/data.tar.gz" ./opt)
    local ipk="$ROOT/dist/opkg-via_${VERSION}_${entware_arch}.ipk"
    rm -f "$ipk"
    (cd "$stage/ipk" && tar --format=ustar --numeric-owner --owner=0 --group=0 \
        -czf "$ipk" ./debian-binary ./data.tar.gz ./control.tar.gz)
    echo "built $ipk ($(stat -c%s "$ipk") bytes)"
    file "$stage/ipk/opt/bin/opkg-via" || true
}

build_one aarch64-3.10 arm64
build_one mipsel-3.4 mipsle softfloat
build_one mips-3.4 mips softfloat

# Delivery ZIP with Chinese filename + docs + checksums.
ZIP_STAGE="$ROOT/build/zip"
rm -rf "$ZIP_STAGE"
mkdir -p "$ZIP_STAGE"
cp "$ROOT/dist/opkg-via_${VERSION}_"*.ipk "$ZIP_STAGE/"
cp "$ROOT/README-说明.md" "$ROOT/实机验收单.md" "$ROOT/catalog.json" "$ZIP_STAGE/"
(cd "$ZIP_STAGE" && sha256sum ./*.ipk README-说明.md 实机验收单.md catalog.json > SHA256SUMS)
ZIP_NAME="opkg-via-Entware借道更新-v${VERSION}.zip"
rm -f "$ZIP_DIR/$ZIP_NAME"
python3 - "$ZIP_STAGE" "$ZIP_DIR/$ZIP_NAME" <<'PY'
import os, sys, zipfile
stage, out = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
    for name in sorted(os.listdir(stage)):
        # zipfile sets UTF-8 flag automatically for non-ASCII names.
        z.write(os.path.join(stage, name), arcname=name)
print("zip:", out, os.path.getsize(out), "bytes")
PY
ls -la "$ROOT/dist" "$ZIP_DIR/$ZIP_NAME"
