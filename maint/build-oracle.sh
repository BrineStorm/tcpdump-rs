#!/bin/sh
# Builds the original tcpdump and libpcap on Linux as a reference for the
# port, from the release tags cloned into upstream/ and upstream-libpcap/.
# Needs cmake, flex, bison, a C compiler and the headers of libcrypto.
# The result is target/oracle/root/bin/tcpdump, linked with libpcap
# statically, like the build that the expected outputs come from.
# With SMB=1 the build has the SMB printer and goes to target/oracle-smb.
# LIBPCAP names another folder of libpcap sources and OUT another output
# folder, for a build with another version of libpcap. CFLAGS gives flags
# of the C compiler, such as these for the fuzzer:
#     CFLAGS="-fsanitize=address -fno-omit-frame-pointer -g" OUT=target/oracle-asan
#     CFLAGS="--coverage -O0" OUT=target/oracle-cov
#
# Usage: sh maint/build-oracle.sh   (from the root of the project)
set -eu

root=$(pwd)
if [ "${SMB:-0}" = 1 ]; then
    out="$root/target/oracle-smb"
    smb=ON
else
    out="$root/target/oracle"
    smb=OFF
fi
out="${OUT:-$out}"
case "$out" in /*) ;; *) out="$root/$out" ;; esac
libpcap="$root/${LIBPCAP:-upstream-libpcap}"
jobs=$(nproc)
cflags="${CFLAGS:-}"

cmake -S "$libpcap" -B "$out/libpcap" \
    -DCMAKE_BUILD_TYPE=RelWithDebInfo \
    -DCMAKE_C_FLAGS="$cflags" \
    -DCMAKE_INSTALL_PREFIX="$out/root" \
    -DBUILD_SHARED_LIBS=OFF \
    -DDISABLE_DBUS=ON -DDISABLE_RDMA=ON -DDISABLE_BLUETOOTH=ON \
    -DDISABLE_NETMAP=ON -DDISABLE_DPDK=ON -DENABLE_REMOTE=OFF
cmake --build "$out/libpcap" -j "$jobs"
cmake --install "$out/libpcap"

cmake -S "$root/upstream" -B "$out/tcpdump" \
    -DCMAKE_BUILD_TYPE=RelWithDebInfo \
    -DCMAKE_C_FLAGS="$cflags" \
    -DCMAKE_INSTALL_PREFIX="$out/root" \
    -DCMAKE_PREFIX_PATH="$out/root" \
    -DWITH_CRYPTO=ON \
    -DENABLE_SMB=$smb
cmake --build "$out/tcpdump" -j "$jobs"
cmake --install "$out/tcpdump"

"$out/root/bin/tcpdump" --version
