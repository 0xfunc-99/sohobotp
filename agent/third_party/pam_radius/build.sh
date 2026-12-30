#!/bin/sh
# Builds the pam_radius_auth.so files the Linux agent carries (agent/internal/pamradius/), from
# the official FreeRADIUS source in this folder. Only needed when that source changes:
#
#   sh agent/third_party/pam_radius/build.sh
#
# Built on an old distribution (Ubuntu 20.04, glibc 2.31) so that the same file loads on every
# supported one; the script refuses a build that needs a newer glibc than 2.28 (RHEL 8).
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="$HERE/../../internal/pamradius"
mkdir -p "$OUT"
cat > "$HERE/.build-inside.sh" <<'IN'
set -eu
export DEBIAN_FRONTEND=noninteractive
case "$ARCH" in amd64) T=x86_64-linux-gnu; M=http://archive.ubuntu.com/ubuntu ;; arm64) T=aarch64-linux-gnu; M=http://ports.ubuntu.com/ubuntu-ports ;; esac
if [ "$(dpkg --print-architecture)" != "$ARCH" ]; then # cross-compile
  sed -i "s/^deb /deb [arch=$(dpkg --print-architecture)] /" /etc/apt/sources.list
  for suite in focal focal-updates focal-security; do echo "deb [arch=$ARCH] $M $suite main universe"; done >> /etc/apt/sources.list
  dpkg --add-architecture "$ARCH"
fi
apt-get update -qq >/dev/null
apt-get install -y -qq make autotools-dev "gcc-$(echo "$T" | tr _ -)" "libpam0g-dev:$ARCH" >/tmp/apt.log 2>&1 || { tail -5 /tmp/apt.log; exit 1; }
cd /tmp
echo "264dfb845c6e5ab68dd18d2e2729d9013184c7d9b4871e907784479e807c8958  /in/pam_radius-3.0.0.tar.gz" | sha256sum -c - >/dev/null
tar xzf /in/pam_radius-3.0.0.tar.gz
cd pam_radius-release_3_0_0
cp /usr/share/misc/config.guess /usr/share/misc/config.sub . # the archive's are from 2007: no aarch64
./configure --build=x86_64-pc-linux-gnu --host="$T" CC="$T-gcc" >/dev/null
make CC="$T-gcc" CFLAGS="-O2 -fPIC -Wall -fstack-protector-strong -D_FORTIFY_SOURCE=2 -ffile-prefix-map=/tmp=." \
     LDFLAGS="-shared -Wl,-z,relro -Wl,-z,now -Wl,--build-id=none" >/dev/null 2>/tmp/make.log || { cat /tmp/make.log; exit 1; }
"$T-strip" --strip-unneeded pam_radius_auth.so
max=$("$T-objdump" -T pam_radius_auth.so | grep -o 'GLIBC_[0-9.]*' | sed 's/GLIBC_//' | sort -Vu | tail -1)
[ "$(printf '%s\n2.28\n' "$max" | sort -V | tail -1)" = 2.28 ] || { echo "needs glibc $max: too new" >&2; exit 1; }
echo "$ARCH: glibc $max, $("$T-objdump" -p pam_radius_auth.so | awk '/NEEDED/{printf "%s ", $2}')"
cp pam_radius_auth.so "/out/pam_radius_auth_$ARCH.so"
IN
case "$(uname -m)" in arm64|aarch64) native=arm64 ;; *) native=amd64 ;; esac
for arch in amd64 arm64; do
  docker run --rm --platform "linux/$native" -e ARCH="$arch" -v "$HERE":/in:ro -v "$OUT":/out ubuntu:20.04 sh /in/.build-inside.sh &
done
wait
for arch in amd64 arm64; do [ -s "$OUT/pam_radius_auth_$arch.so" ] || { echo "no module for $arch" >&2; exit 1; }; done
rm -f "$HERE/.build-inside.sh"
ls -l "$OUT"/*.so
