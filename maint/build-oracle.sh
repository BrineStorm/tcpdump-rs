#!/bin/sh
# Builds the original tcpdump and libpcap on Linux as a reference for the
# port, from the release tags cloned into upstream/ and upstream-libpcap/.
# Needs cmake, flex, bison, a C compiler and the headers of libcrypto.
# The result is target/oracle/root/bin/tcpdump, linked with libpcap
# statically, like the build that the expected outputs come from.
#
# Usage: sh maint/build-oracle.sh   (from the root of the project)
set -eu

root=$(pwd)
out="$root/target/oracle"
jobs=$(nproc)

cmake -S "$root/upstream-libpcap" -B "$out/libpcap" \
    -DCMAKE_BUILD_TYPE=RelWithDebInfo \
    -DCMAKE_INSTALL_PREFIX="$out/root" \
    -DBUILD_SHARED_LIBS=OFF \
    -DDISABLE_DBUS=ON -DDISABLE_RDMA=ON -DDISABLE_BLUETOOTH=ON \
    -DDISABLE_NETMAP=ON -DDISABLE_DPDK=ON -DENABLE_REMOTE=OFF
cmake --build "$out/libpcap" -j "$jobs"
cmake --install "$out/libpcap"

cmake -S "$root/upstream" -B "$out/tcpdump" \
    -DCMAKE_BUILD_TYPE=RelWithDebInfo \
    -DCMAKE_INSTALL_PREFIX="$out/root" \
    -DCMAKE_PREFIX_PATH="$out/root" \
    -DWITH_CRYPTO=ON
cmake --build "$out/tcpdump" -j "$jobs"
cmake --install "$out/tcpdump"

"$out/root/bin/tcpdump" --version
