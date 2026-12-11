#!/usr/bin/env bash
set -euo pipefail

# Build reproducible cross-platform release tarballs with LICENSE, NOTICE, README, and checksums.txt.
# Usage: scripts/build-release.sh [v0.2.3] [dist]

EMBED_VER="$(sed -n 's/^const Version = "\(.*\)"/\1/p' embed.go)"
if [[ -z "$EMBED_VER" ]]; then
  echo "error: could not parse Version from embed.go" >&2
  exit 1
fi

TAG="${1:-v${EMBED_VER}}"
OUT_DIR="${2:-dist}"
VER="${TAG#v}"

if [[ "$VER" != "$EMBED_VER" ]]; then
  echo "error: requested tag '${TAG}' (version '${VER}') does not match embed.go Version '${EMBED_VER}'" >&2
  exit 1
fi

SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || echo 0)}"
export SOURCE_DATE_EPOCH

rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"

TMP_STAGE="$(mktemp -d)"
cleanup() { rm -rf "$TMP_STAGE"; }
trap cleanup EXIT

for target in "darwin:amd64" "darwin:arm64" "linux:amd64" "linux:arm64"; do
  OS="${target%%:*}"
  ARCH="${target#*:}"
  STAGE="${TMP_STAGE}/${OS}-${ARCH}"
  mkdir -p "$STAGE"
  CGO_ENABLED=0 GOOS="$OS" GOARCH="$ARCH" go build -trimpath -buildvcs=false -ldflags="-s -w" -o "${STAGE}/mp-lint" ./cmd/mp-lint
  cp README.md LICENSE NOTICE "$STAGE/"
  python3 - "${OUT_DIR}/mp-lint_${VER}_${OS}_${ARCH}.tar.gz" "$STAGE" "$SOURCE_DATE_EPOCH" <<'PY'
import gzip, os, sys, tarfile

out_path, stage_dir, epoch_str = sys.argv[1], sys.argv[2], sys.argv[3]
epoch = int(epoch_str)
entries = [
    ("LICENSE", 0o644),
    ("NOTICE", 0o644),
    ("README.md", 0o644),
    ("mp-lint", 0o755),
]

with open(out_path, "wb") as raw_fp:
    with gzip.GzipFile(filename="", mode="wb", fileobj=raw_fp, compresslevel=9, mtime=0) as gz_fp:
        with tarfile.open(fileobj=gz_fp, mode="w", format=tarfile.USTAR_FORMAT) as tf:
            for name, mode in entries:
                src = os.path.join(stage_dir, name)
                info = tarfile.TarInfo(name=name)
                info.size = os.path.getsize(src)
                info.mtime = epoch
                info.mode = mode
                info.uid = 0
                info.gid = 0
                info.uname = ""
                info.gname = ""
                with open(src, "rb") as f:
                    tf.addfile(info, f)
PY
done

if command -v sha256sum >/dev/null 2>&1; then
  (cd "$OUT_DIR" && LC_ALL=C sha256sum mp-lint_*.tar.gz > checksums.txt)
else
  (cd "$OUT_DIR" && LC_ALL=C shasum -a 256 mp-lint_*.tar.gz > checksums.txt)
fi

cat "${OUT_DIR}/checksums.txt"
