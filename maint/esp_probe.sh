#!/bin/bash
# Compares the port with the build of the original on -E secrets. Run in WSL
# from the root of the project after maint/build-oracle.sh and a release
# build into target/wsl.
export TZ=GMT0
O=target/oracle/root/bin/tcpdump
P=target/wsl/release/tcpdump
T=upstream/tests
n=0; bad=0
while IFS= read -r secret; do
  for f in 02-sunrise-sunset-esp.pcap 08-sunrise-sunset-esp2.pcap espudp1.pcap isakmp4500.pcap ikev2pI2.pcap; do
    for opt in "-nnv" "-nnvvv -c 3"; do
      n=$((n+1))
      eo=$($O $opt -r $T/$f -E "$secret" 2>target/esp_o.err; echo "exit $?"; cat target/esp_o.err)
      ep=$($P $opt -r $T/$f -E "$secret" 2>target/esp_p.err; echo "exit $?"; cat target/esp_p.err)
      if [ "$eo" != "$ep" ]; then
        bad=$((bad+1))
        echo "== $f $opt -E '$secret'"
        if [ $bad -le 4 ]; then
          diff <(echo "$eo") <(echo "$ep") | head -6
        fi
      fi
    done
  done
done <<'EOF'
3des:0xzy
3des:0x1y
0x1@1.2.3.4
x@1.2.3.4 3des:0x00
1@::1:2 3des:0x00
3des:0x
foo:x
3DES:x
des-ede3-cbc:0x4043434545464649494a4a4c4c4f4f515152525454575758
0x12345678@192.1.2.45 3des-cbc-hmac96:0x4043434545464649494a4a4c4c4f4f515152525454575758
0x12345678@192.1.2.45 aes128-cbc-hmac96:0x00112233445566778899aabbccddeeff
0x12345678@192.1.2.45 aes256:short
0x12345678@192.1.2.45 bf-cbc:0x00112233445566778899aabbccddeeff
file upstream/tests/esp-secrets.txt
file upstream/tests/ikev2pI2-secrets.txt
file upstream/tests/nosuchfile
file upstream/tests
ikev2 I 0x00
ikev2 X 0x00 0x00 sha1:x aes128:x
1@1.2.3.4.5 3des:x
aes128:0x0011,des-ede3:k
aes-128-ctr:0x00112233445566778899aabbccddeeff
aes-256-gcm:0x00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff
aes-128-ocb:0x00112233445566778899aabbccddeeff
aes-128-xts:0x00112233445566778899aabbccddeeff00112233445566778899aabbccddeef0
aes-128-ccm:0x00112233445566778899aabbccddeeff
des-ede3-cfb1:0x4043434545464649494a4a4c4c4f4f515152525454575758
des-ede-ofb:0x4043434545464649494a4a4c4c4f4f51
aes-192-cfb8:0x00112233445566778899aabbccddeeff0011223344556677
id-aes128-wrap:0x00112233445566778899aabbccddeeff
aes128-wrap-pad:0x00112233445566778899aabbccddeeff
id-smime-alg-cms3deswrap:0x4043434545464649494a4a4c4c4f4f515152525454575758
EOF
echo "runs $n, differences $bad"
