#!/bin/sh
# Opens the results of a run of fuzz.yml. Each runner leaves an artifact with
# key.enc, the key of the run encrypted with maint/fuzz-public.pem, and
# fuzz.tar.gz.enc, the results encrypted with that key.
#
#   gh run download RUN -D target/fuzz-dl
#   sh maint/fuzz-open.sh PRIVATE-KEY target/fuzz-dl/fuzz-RUN-1
#
# The results go into the folder of the artifact.
set -eu
private=$1
dir=$2
openssl pkeyutl -decrypt -inkey "$private" -pkeyopt rsa_padding_mode:oaep \
    -pkeyopt rsa_oaep_md:sha256 -in "$dir/key.enc" -out "$dir/key"
openssl enc -d -aes-256-cbc -pbkdf2 -pass "file:$dir/key" -in "$dir/fuzz.tar.gz.enc" |
    tar xzf - -C "$dir"
