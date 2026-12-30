#!/usr/bin/env python3
"""Compares the live capture of the port with that of the original on Linux.

Both programs capture the same traffic at the same time, once for each
command line of CASES, and have to give the same output, the same messages
with the counters, and the same exit status. For the filters of SELECTED the
expected output is a part of what the original prints. The traffic goes over
a loopback interface and a veth pair of a network namespace of its own, so
nothing else is in it. A mount namespace of its own lets it mount the sysfs
of that network namespace, where libpcap looks for wireless interfaces.

    unshare -rnm python3 -I maint/capture_compare.py PROGRAM [ORIGINAL]

ORIGINAL is target/oracle/root/bin/tcpdump unless it is given, which
maint/build-oracle.sh builds. A system without namespaces for users needs
`sudo unshare -nm` in place of `unshare -rnm`.
"""

import os
import re
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

# A filter with more instructions than the kernel takes, so the program runs
# it itself.
LONG = "vlan 7 and not (" + " or ".join(
    f"ether host 2:0:0:1:{i >> 8:x}:{i & 255:x}" for i in range(600)) + ")"

# Filters on what the kernel knows of a packet beside its bytes. The port
# gets the first command line and the original the second. The lines of the
# original with the text are the output that the port has to give. For the
# direction and the interface see libpcap issue 1482.
SELECTED = [
    (["-i", "v0", "-e", "inbound"], ["-i", "v0", "-e", "-Q", "in"], b""),
    (["-i", "v0", "-e", "outbound"], ["-i", "v0", "-e", "-Q", "out"], b""),
    (["-i", "v0", "-e", "ifindex 1"], ["-i", "v0", "-e"], b"no such text"),
    (["-i", "v0", "-e", "not ifindex 1"], ["-i", "v0", "-e"], b""),
]

# Filters on a VLAN tag for the port alone. Each has to give the lines with the
# tag from a capture of the port without a filter.
TAGGED = [
    ["-i", "v0", "-e", "vlan 7"],
    ["-i", "v0", "-e", "vlan 7", "--immediate-mode"],
    ["-i", "v0", "-e", LONG],
    ["-i", "v0", "-e", "--immediate-mode", LONG],
]

# The command lines, without -n and -t.
CASES = [
    ["-i", "v0"],
    ["-i", "v0", "-e", "-xx"],
    ["-i", "v0", "-e", "-v", "--immediate-mode"],
    ["-i", "v0", "-e", "--immediate-mode", "-s", "40"],
    ["-i", "v0", "-e", "-s", "40", "-xx"],
    ["-i", "v0", "-s", "1", "-B", "1"],
    ["-i", "v0", "-B", "4096", "-p"],
    ["-i", "v0", "--time-stamp-precision=nano", "-e"],
    ["-i", "v0", "-y", "EN10MB", "-q"],
    ["-i", "v0", "-j", "adapter"],
    ["-i", "v0", "-j", "host", "-e"],
    ["-i", "any", "-j", "adapter_unsynced"],
    ["-i", "v0", "-Q", "in"],
    ["-i", "v0", "-Q", "out", "-e"],
    ["-i", "v0", "-c", "1"],
    ["-i", "v0", "-c", "4"],
    ["-i", "v0", "-c", "4", "--immediate-mode"],
    ["-i", "v0", "ip"],
    ["-i", "v0", "-e", "vlan"],
    ["-i", "v0", "udp port 9"],
    ["-i", "lo"],
    ["-i", "lo", "-e", "-v", "-s", "0", "greater 9000"],
    ["-i", "lo", "-e", "--immediate-mode", "icmp or udp"],
    ["-i", "lo", "-Q", "in", "-c", "2"],
    ["-i", "any"],
    ["-i", "any", "-e", "-xx", "-s", "60"],
    # Its frames are of 256 KiB, so the usual ring has room for a few.
    ["-i", "any", "-e", "--immediate-mode", "-B", "32768"],
    ["-i", "any", "-e", "-y", "LINUX_SLL"],
    ["-i", "any", "-e", "ip and udp"],
    ["-i", "any", "-e", "inbound"],
    ["-i", "any", "-e", "ifindex 1"],
    ["-e"],
    ["-i", "1", "-e"],
    # These two go down and away during the capture.
    ["-i", "off0"],
    ["-i", "gone0"],
    # These two end on the signals of STOPPED_BY.
    ["-i", "v0", "-s", "64"],
    ["-i", "lo", "-s", "64"],
]

# The cases of CASES that end on another signal than SIGINT.
STOPPED_BY = {
    ("-i", "v0", "-s", "64"): signal.SIGTERM,
    ("-i", "lo", "-s", "64"): signal.SIGHUP,
}

# The command lines that end without traffic.
ERRORS = [
    ["-i", "nosuch0"],
    ["-i", "v0", "-L"],
    ["-i", "lo", "-L"],
    ["-i", "any", "-L"],
    ["-i", "v0", "-I"],
    ["-i", "any", "-I"],
    ["-i", "nosuch0", "-I"],
    ["-i", "nosuch0", "-I", "-L"],
    ["-i", "lo", "-I", "-L"],
    ["-i", "", "-I"],
    ["-i", "v0", "-y", "LINUX_SLL"],
    ["-i", "v0", "-J"],
    ["-i", "lo", "-J"],
    ["-i", "any", "-J"],
    ["-i", "nosuch0", "-J"],
    ["-i", "nosuch0", "-j", "adapter"],
    ["-i", "v0", "nonsense"],
    ["-i", "down0", "-c", "1"],
    ["-D"],
    ["-i", "0"],
    ["-i", "99"],
    ["-i", "v0/"],
    ["-i", "a/b", "-I"],
]

# The command lines on virtual CAN, when the kernel has it. A load of one of
# the first four bytes runs in the kernel, a longer one in the program.
CAN_CASES = [
    ["-i", "vcan0"],
    ["-i", "vcan0", "-Q", "out", "-xx"],
    ["-i", "vcan0", "-xx", "-s", "6"],
    ["-i", "vcan0", "-xx", "link[0] == 0x80"],
    ["-i", "vcan0", "-xx", "link[0:4] & 0x7ff == 0x123"],
]
CAN_ERRORS = [
    ["-i", "vcan0", "-L"],
    ["-i", "vcan0", "-y", "EN10MB"],
]
# The command lines on tunnels, when the kernel has them. A tunnel of GRE has
# a hardware type that libpcap does not know, and it captures cooked.
TUNNEL_CASES = [
    ["-i", "gre1", "-xx"],
    ["-i", "gre1", "-e", "udp"],
    ["-i", "ipip1", "-xx"],
]
TUNNEL_ERRORS = [
    ["-i", "gre1", "-L"],
    ["-i", "ipip1", "-L"],
    ["-i", "sit1", "-L"],
    ["-i", "vsm0", "-L"],
]
TUNNELS = [
    "ip link add gre1 type gre local 127.0.0.1 remote 127.0.0.2",
    "ip addr add 10.7.1.1 peer 10.7.1.2 dev gre1",
    "ip link set gre1 up",
    "ip link add ipip1 type ipip local 127.0.0.1 remote 127.0.0.3",
    "ip addr add 10.7.2.1 peer 10.7.2.2 dev ipip1",
    "ip link set ipip1 up",
    "ip link add sit1 type sit local 127.0.0.1 remote 127.0.0.4",
    "ip link add vsm0 type vsockmon",
]
# The command lines on the log groups and queues of netfilter, when nft is
# there. A group or a queue takes one program, so the port and the original
# capture one after the other.
# The small snapshot length is compared on nfqueue.
NETFILTER_CASES = [
    ["-i", "nflog:5"],
    ["-i", "nflog:5", "-v", "-xx"],
    ["-i", "nflog:5", "-y", "IPV4", "-xx"],
    ["-i", "nflog:5,6", "-c", "4"],
    ["-i", "nflog:0x6", "-B", "1024"],
    ["-i", "nfqueue:7", "-xx"],
    ["-i", "nfqueue:7", "-s", "30", "-xx"],
    ["-i", "nfqueue:7", "-c", "2"],
    ["-i", "nfqueue:7", "udp port 10"],
    ["-i", "nflog:5", "-y", "IPV4", "udp port 10"],
    ["-i", "nflog:5", "-j", "adapter"],
]
NETFILTER_ERRORS = [
    ["-i", "nflog:x"],
    ["-i", "nflog:5x"],
    ["-i", "nflog:70000"],
    ["-i", "nflog:-1"],
    ["-i", "nflog:" + ",".join(map(str, range(33)))],
    ["-i", "nflog:5", "-L"],
    ["-i", "nfqueue:7", "-L"],
    ["-i", "nfqueue:7", "-y", "NFLOG"],
    ["-i", "nflog:5", "-Q", "in"],
    ["-i", "nflog:5", "--time-stamp-precision=nano"],
    ["-i", "nflog:5", "-I"],
    ["-i", "nflog:5", "-J"],
]
NETFILTER_RULES = [
    "add table inet t",
    "add chain inet t out { type filter hook output priority 0; }",
    "add rule inet t out udp dport { 9, 10 } log group 5",
    "add rule inet t out udp dport 10 log group 6",
    "add chain inet t q { type filter hook output priority 10; }",
    "add rule inet t q udp dport { 9, 10 } queue num 7 bypass",
]
# Names of USB buses that no system has, or that are no buses.
USB_ERRORS = [
    ["-i", "usbmon4294967295"],
    ["-i", "usbmon4294967295", "-I"],
    ["-i", "usbmon4294967295", "-L"],
    ["-i", "usbmon"],
    ["-i", "usbmon+1"],
    ["-i", "usbmon4294967296"],
]
# The command lines on all USB buses, when the kernel has usbmon. Each
# program asks the devices for their descriptors when it starts, so the
# programs capture one after the other. Hex dumps would show the times.
USB_CASES = [
    ["-i", "usbmon0"],
    ["-i", "usbmon0", "-s", "10"],
    ["-i", "usbmon0", "-s", "100", "-v"],
    ["-i", "usbmon0", "-e"],
    ["-i", "usbmon0", "-c", "3"],
    ["-i", "usbmon0", "len > 100"],
    ["-i", "usbmon0", "ip"],
    ["-i", "usbmon0", "-Q", "in"],
    ["-i", "usbmon0", "-j", "adapter"],
]
# The command lines that end before they capture.
USB_ONCE = [
    ["-i", "usbmon0", "-L"],
    ["-i", "usbmon0", "-I"],
    ["-i", "usbmon0", "-y", "USB_LINUX"],
    ["-i", "usbmon0", "--time-stamp-precision=nano"],
    ["-i", "usbmon0", "-J"],
]
# Wireless interfaces of mac80211_hwsim, made in the namespace by the
# script. wlan0 is up, wlan1 is down, watch0 is a monitor interface of the
# radio of wlan0, inj0 one of the radio of wlan1 that sends the frames.
WIRELESS_ERRORS = [
    ["-D"],
    ["-i", "wlan0", "-L"],
    ["-i", "wlan0", "-I", "-L"],
    ["-i", "watch0", "-L"],
    ["-i", "watch0", "-I", "-L"],
    ["-i", "wlan0", "-I", "-y", "EN10MB"],
]

WIRELESS_CASES = [
    ["-i", "wlan0", "-I"],
    ["-i", "wlan0", "-I", "-e"],
    ["-i", "wlan0", "-I", "-xx", "-c", "5"],
    ["-i", "wlan0", "-I", "-v", "-s", "60"],
    ["-i", "wlan0", "-I", "-y", "IEEE802_11"],
    ["-i", "wlan0", "-I", "type data"],
    ["-i", "wlan0", "-I", "wlan addr2 2:0:0:0:0:1"],
    ["-i", "wlan0", "-I", "-Q", "in"],
    ["-i", "wlan0"],
    ["-i", "watch0"],
    ["-i", "watch0", "-I", "-e"],
]

# The capture of a radio whose name mon0 is taken, and monitor mode on an
# interface that is down. Each program runs alone, so the monitor
# interfaces it leaves behind are its own, and they have to be the same.
MON0_BUSY = ["-i", "wlan0", "-I", "-c", "1"]
DOWN = ["-i", "wlan1", "-I"]
# Monitor mode without the right to add an interface.
NO_RIGHTS = ["setpriv", "--bounding-set", "-net_admin"]

# linux/usbdevice_fs.h.
USBDEVFS_CONTROL = 0xC0185500
# linux/can/raw.h, the frames of CAN FD and CAN XL.
CAN_RAW_FD_FRAMES = 5
CAN_RAW_XL_FRAMES = 7


def can_frames():
    """CAN frames of the three kinds, with an extended identifier too."""
    cc = struct.pack("=IB3x8s", 0x123, 3, b"abc")
    extended = struct.pack("=IB3x8s", 0x80000000 | 0x1abcdef, 8, b"12345678")
    fd = struct.pack("=IBBxx64s", 0x456, 12, 0x01, bytes(range(12)))
    xl = struct.pack("=IBBHI", 0x89, 0x80, 0x03, 20, 0x01020304) + bytes(20)
    return [cc, extended, fd, xl]


def udp(sport, dport, data, tags=b""):
    """An Ethernet frame with a UDP packet."""
    head = struct.pack(">HHHH", sport, dport, 8 + len(data), 0)
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 28 + len(data), 0, 0, 64, 17, 0,
                     bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2]))
    total = sum(struct.unpack(">10H", ip))
    total = (total >> 16) + (total & 0xffff)
    ip = ip[:10] + struct.pack(">H", ~(total + (total >> 16)) & 0xffff) + ip[12:]
    return (bytes.fromhex("020000000002020000000001") + tags + b"\x08\x00"
            + ip + head + data)


def ipv4_udp(ident, dport, data):
    """A datagram with fixed numbers, so each run sees the same bytes. The
    kernel fills in the checksum of the IP header."""
    header = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 28 + len(data), ident, 0, 64, 17, 0,
                         bytes([127, 0, 0, 1]), bytes([127, 0, 0, 1]))
    return header + struct.pack(">HHHH", 4000 + ident, dport, 8 + len(data), 0) + data


def genl(sock, family, cmd, attrs, version=1):
    """One request of generic netlink. Gives the attributes of the replies
    and fails on an error."""
    body = b"".join(struct.pack("=HH", 4 + len(data), kind) + data + bytes(-len(data) % 4)
                    for kind, data in attrs)
    msg = struct.pack("=BBH", cmd, version, 0) + body
    sock.send(struct.pack("=IHHII", 16 + len(msg), family, 5, 0, 0) + msg)
    replies = []
    while True:
        data = sock.recv(65536)
        while data:
            length, kind = struct.unpack_from("=IH", data)
            if kind == 2:
                error = struct.unpack_from("=i", data, 16)[0]
                if error < 0:
                    raise OSError(-error, os.strerror(-error))
                return replies
            attrs, at = {}, 20
            while at + 4 <= length:
                size, key = struct.unpack_from("=HH", data, at)
                attrs[key & 0x3fff] = data[at + 4:at + size]
                at += (size + 3) & ~3
            replies.append(attrs)
            data = data[(length + 3) & ~3:]


def genl_family(sock, name):
    reply = genl(sock, 0x10, 3, [(2, name.encode() + b"\0")])
    return struct.unpack("=H", reply[0][1])[0]


def make_radios():
    """Two radios of mac80211_hwsim in the namespace, with a monitor
    interface on each. False when the kernel has no such module."""
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 16) as sock:
        try:
            hwsim = genl_family(sock, "MAC80211_HWSIM")
        except OSError:
            return False
        nl80211 = genl_family(sock, "nl80211")
        for _ in range(2):
            genl(sock, hwsim, 4, [])
        for name, device in [("watch0", "wlan0"), ("inj0", "wlan1")]:
            genl(sock, nl80211, 7, [(3, struct.pack("=I", socket.if_nametoindex(device))),
                                    (4, name.encode() + b"\0"), (5, struct.pack("=I", 6))])
    for name in ("wlan0", "watch0", "inj0"):
        subprocess.run(["ip", "link", "set", name, "up"], check=True)
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
    sock.bind(("inj0", 0))
    WIRELESS_SOCKETS.append(sock)
    return True


def send_wireless(burst):
    """Data frames that the radio of wlan1 sends, with an empty radiotap
    header, and that the radio of wlan0 receives."""
    inj, = WIRELESS_SOCKETS
    for i in range(4):
        frame = (bytes.fromhex("08000000ffffffffffff020000000001020000000002")
                 + struct.pack("<H", (burst * 4 + i) << 4)
                 + bytes.fromhex("aaaa030000000800")
                 + ipv4_udp(burst * 4 + i, 9, bytes([burst]) * 20))
        inj.send(bytes.fromhex("0000080000000000") + frame)


def delete_monitor(name):
    """Deletes a wireless interface, which rtnetlink cannot do."""
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 16) as sock:
        genl(sock, genl_family(sock, "nl80211"), 8,
             [(3, struct.pack("=I", socket.if_nametoindex(name)))])


def monitors():
    return [name for _, name in socket.if_nameindex() if name.startswith("mon")]


def alone(exe, args):
    """One capture alone, with the monitor interfaces it left behind, which
    are then deleted."""
    before = set(monitors())
    run = Run(exe, args)
    run.wait_ready()
    if run.process.poll() is None:
        send_wireless(0)
        time.sleep(1)
    if run.process.poll() is None:
        run.process.send_signal(signal.SIGINT)
    code, out, err = run.result()
    # The programs run one after another and see other frames, so the
    # times of the radio differ.
    result = code, re.sub(rb"\d+us tsft", b"tsft", out), err
    left = sorted(set(monitors()) - before)
    for name in left:
        delete_monitor(name)
    return result, len(left)


def send_netfilter():
    with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW) as sock:
        for ident, dport, size in [(1, 9, 4), (2, 10, 300), (3, 9, 1200), (4, 10, 2),
                                   (5, 11, 8), (6, 9, 60)]:
            sock.sendto(ipv4_udp(ident, dport, bytes([ident]) * size), ("127.0.0.1", 0))


def netfilter_capture(exe, args):
    """One capture of netfilter with its traffic."""
    run = Run(exe, args)
    run.wait_ready()
    send_netfilter()
    # The kernel sends the messages of a log group a second after the first
    # one at most.
    time.sleep(1.5)
    if run.process.poll() is None:
        run.process.send_signal(signal.SIGINT)
    return run.result()


def usb_devices():
    import glob
    return sorted(glob.glob("/dev/bus/usb/*/*"))


def ask_usb_device(path):
    """Asks a device for its descriptor, an event on its bus."""
    import ctypes
    import fcntl
    import os
    data = ctypes.create_string_buffer(18)
    # struct usbdevfs_ctrltransfer, GET_DESCRIPTOR of the device.
    ctrl = bytearray(struct.pack("=BBHHHIxxxxQ", 0x80, 6, 1 << 8, 0, 18, 5000,
                                 ctypes.addressof(data)))
    fd = os.open(path, os.O_RDWR)
    try:
        fcntl.ioctl(fd, USBDEVFS_CONTROL, ctrl)
    finally:
        os.close(fd)


def usb_capture(exe, args):
    """One capture of the USB buses, with the requests of its own start.
    libpcap stops at the next event after the signal, so one follows it."""
    run = Run(exe, args)
    run.wait_ready()
    time.sleep(1)
    if run.process.poll() is None:
        run.process.send_signal(signal.SIGINT)
        time.sleep(0.2)
        ask_usb_device(usb_devices()[0])
    return run.result()


def missing(group, text):
    """Says that this kernel lacks a group of cases. REQUIRE names the groups
    that have to run."""
    import os
    if group in os.environ.get("REQUIRE", "").split():
        sys.exit(text)
    print(text)


def nft():
    """The command of nft, or None."""
    import os
    import shutil
    if os.environ.get("NFT"):
        return os.environ["NFT"].split()
    if shutil.which("nft"):
        return ["nft"]
    root = os.path.abspath("target/nft/root")
    if os.path.exists(f"{root}/usr/sbin/nft"):
        return ["env", f"LD_LIBRARY_PATH={root}/usr/lib/x86_64-linux-gnu",
                f"{root}/usr/sbin/nft"]
    return None


def send(burst):
    """One series of packets, all within a few milliseconds."""
    peer, own = PACKET_SOCKETS
    data = bytes([burst]) * 20
    for i in range(3):
        peer.send(udp(1000 + i, 9 + i, data))
        peer.send(udp(2000 + i, 9, data, struct.pack(">HH", 0x8100, 0x2007)))
        own.send(udp(3000 + i, 9, data))
    peer.send(udp(4000, 9, data, struct.pack(">HH", 0x88a8, 5)))
    peer.send(udp(4001, 9, data, struct.pack(">HHHH", 0x88a8, 5, 0x8100, 6)))
    own.send(udp(4002, 9, data, struct.pack(">HH", 0x8100, 7)))
    peer.send(udp(5000, 9, bytes(1400)))
    peer.send(bytes.fromhex("ffffffffffff0200000000010806") + bytes.fromhex(
        "00010800060400010200000000010a0000010000000000000a000002") + bytes(18))
    # On loopback the kernel makes the headers. No program listens, so an
    # ICMP error comes back for each datagram.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for size in [10, 1000, 30000]:
            sock.sendto(bytes(size), ("127.0.0.1", 9))
    for sock in CAN_SOCKETS:
        for frame in can_frames():
            sock.send(frame)
    if TUNNEL_PEERS:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            for peer in TUNNEL_PEERS:
                sock.sendto(bytes([burst]) * 12, (peer, 9))


class Run:
    """A program that captures into files."""

    def __init__(self, exe, args, prefix=()):
        self.out = tempfile.TemporaryFile()
        self.err = tempfile.TemporaryFile()
        self.process = subprocess.Popen([*prefix, exe, "-n", "-t", *args], stdout=self.out,
                                        stderr=self.err, stdin=subprocess.DEVNULL)

    def read(self, file):
        file.seek(0)
        return file.read()

    def wait_ready(self):
        """Waits until the program captures or has ended."""
        end = time.monotonic() + 30
        while b"listening on" not in self.read_err() and self.process.poll() is None:
            if time.monotonic() > end:
                sys.exit(f"no capture: {self.process.args[:6]}")
            time.sleep(0.02)

    def read_err(self):
        # The program writes through the same offset, so it stays as it is.
        with open(f"/proc/self/fd/{self.err.fileno()}", "rb") as file:
            return file.read()

    def result(self):
        try:
            code = self.process.wait(20)
        except subprocess.TimeoutExpired:
            self.process.kill()
            code = "timeout"
        return code, self.read(self.out), self.read(self.err)


def without_other_modules(result):
    """The list of -D without the devices that the port asks the libpcap of
    the system for, which the build of the original leaves out."""
    code, out, err = result
    names = [line.split(b".", 1)[1] for line in out.splitlines(True) if b"." in line]
    # An RDMA device has the name of its driver, only its description is fixed.
    kept = [
        name
        for name in names
        if not name.startswith((b"bluetooth", b"dbus-")) and b" (RDMA sniffer)" not in name
    ]
    return code, b"".join(b"%d.%s" % item for item in enumerate(kept, 1)), err


def show(name, result):
    code, out, err = result
    lines = out.decode("latin-1").splitlines()
    print(f"  {name}: status {code}, {len(lines)} lines")
    for line in err.decode("latin-1").splitlines():
        print(f"    {line[:200]}")


def compare(args, ours, theirs):
    """Whether both ended the same way, a program that had to be killed
    never does."""
    if args == ["-D"]:
        ours = without_other_modules(ours)
    if args == ["-i", "99"]:
        # The message counts the devices of -D, whose list is compared above.
        ours, theirs = (
            (code, out, re.sub(rb"only \d+ ", b"only N ", err))
            for code, out, err in (ours, theirs)
        )
    if "-c" in args and "--immediate-mode" in args:
        # The program stops while the series still comes, so the packets that
        # the kernel and the interface count after the last one depend on the
        # moment. The line of the interface is there only above 0.
        ours, theirs = (
            (code, out, re.sub(rb"\n\d+ packets? dropped by interface", b"", re.sub(
                rb"\b[1-9]\d* packets? received", b"N packets received", err)))
            for code, out, err in (ours, theirs)
        )
    if ours == theirs and ours[0] != "timeout":
        return True
    print("DIFFERENT", " ".join(args)[:100])
    show("port", ours)
    show("original", theirs)
    a, b = (r[1].decode("latin-1").splitlines() for r in (ours, theirs))
    for i in range(max(len(a), len(b))):
        x, y = (r[i] if i < len(r) else "(nothing)" for r in (a, b))
        if x != y:
            print(f"  line {i + 1}\n    {x[:200]}\n    {y[:200]}")
            break
    return False


def wireless_captures(exes, cases):
    """Runs all wireless cases on the same frames. Gives those that differ,
    and all of them when no capture saw a frame."""
    runs = [[Run(exe, args) for exe in exes] for args in cases]
    for pair in runs:
        for run in pair:
            run.wait_ready()
    for burst in range(3):
        send_wireless(burst)
        time.sleep(1.5)
    for pair in runs:
        for run in pair:
            if run.process.poll() is None:
                run.process.send_signal(signal.SIGINT)
    results = [[run.result() for run in pair] for pair in runs]
    if not any(theirs[1].strip() for _, theirs in results):
        print("NO FRAMES")
        return cases
    return [args for args, pair in zip(cases, results) if not compare(args, *pair)]


def compare_selected(text, ours, theirs):
    """The results of a case of SELECTED or TAGGED for compare. The counters of the
    kernel depend on its filter, so of the messages only the number of
    captured packets is in them. An interrupted program ends with an empty
    line."""
    lines = [line for line in theirs[1].splitlines(True) if line.strip() and text in line]
    captured = re.findall(rb"^\d+ packets? captured$", ours[2], re.M)
    count = b"%d packet%s captured" % (len(lines), b"" if len(lines) == 1 else b"s")
    return (ours[0], ours[1], b"\n".join(captured)), (theirs[0], b"".join(lines) + b"\n", count)


def captures(exes, cases):
    """Runs all cases and those of SELECTED and TAGGED on the same traffic.
    Gives the ones that differ."""
    subprocess.run("ip link add off0 type dummy; ip link add gone0 type dummy;"
                   "ip link set off0 up; ip link set gone0 up", shell=True, check=True)
    runs = [[Run(exe, args) for exe in exes] for args in cases]
    selections = [(args, whole, text, exes[1]) for args, whole, text in SELECTED]
    selections += [(args, ["-i", "v0", "-e"], b" vlan 7,", exes[0]) for args in TAGGED]
    selected = [[Run(exes[0], args), Run(exe, whole)] for args, whole, _, exe in selections]
    for pair in runs + selected:
        for run in pair:
            run.wait_ready()
    # The blocks of the ring end one second after their first packets, so
    # each series is in blocks of its own.
    for burst in range(3):
        send(burst)
        if burst == 1:
            subprocess.run("ip link set off0 down; ip link del gone0", shell=True, check=True)
        time.sleep(1.5)
    subprocess.run("ip link del off0", shell=True, check=True)
    for args, pair in zip(cases, runs):
        for run in pair:
            if run.process.poll() is None:
                run.process.send_signal(STOPPED_BY.get(tuple(args), signal.SIGINT))
    for pair in selected:
        for run in pair:
            if run.process.poll() is None:
                run.process.send_signal(signal.SIGINT)
    bad = [args for args, pair in zip(cases, runs)
           if not compare(args, *(run.result() for run in pair))]
    return bad + [args for (args, _, text, _), pair in zip(selections, selected)
                  if not compare(args, *compare_selected(text, *(r.result() for r in pair)))]


SIGNALS = ["-i", "v0", "-w", "FILE", "then SIGUSR2 and SIGUSR1"]


def signals(exes):
    """Captures into files and sends SIGUSR2, which flushes the file, then
    SIGUSR1, which prints the counters. Gives the sizes of the file before
    and after SIGUSR2 as the output."""
    files = [tempfile.NamedTemporaryFile(suffix=".pcap") for _ in exes]
    runs = [Run(exe, ["-i", "v0", "-w", file.name]) for exe, file in zip(exes, files)]
    for run in runs:
        run.wait_ready()
    # The block of the ring ends one second after its first packets.
    send(0)
    time.sleep(1.5)
    sizes = [[os.path.getsize(file.name)] for file in files]
    for run in runs:
        run.process.send_signal(signal.SIGUSR2)
    time.sleep(0.5)
    for size, file in zip(sizes, files):
        size.append(os.path.getsize(file.name))
    for run in runs:
        run.process.send_signal(signal.SIGUSR1)
    time.sleep(0.5)
    for run in runs:
        run.process.send_signal(signal.SIGINT)
    results = [run.result() for run in runs]
    for file in files:
        file.close()
    return [(code, f"sizes {size}\n".encode(), err)
            for (code, _, err), size in zip(results, sizes)]


NANO = ["-i", "v0", "--time-stamp-precision=nano", "-w", "FILE"]


def records(data):
    """The header of a pcap file and its records without the times as text,
    or the error when a time has more than nine digits of fraction."""
    header, at, rest = data[:24], 24, []
    while at + 16 <= len(data):
        frac, caplen, length = struct.unpack_from("=III", data, at + 4)
        if frac >= 1_000_000_000:
            return f"fraction {frac}"
        rest.append((length, data[at + 16:at + 16 + caplen]))
        at += 16 + caplen
    return f"magic {header[:4].hex()} rest {header[4:].hex()} records {rest!r}"


def nano_files(exes):
    """Captures into files with times in nanoseconds. Gives the header of
    the file and the records without their times as the output."""
    files = [tempfile.NamedTemporaryFile(suffix=".pcap") for _ in exes]
    runs = [Run(exe, [*NANO[:-1], file.name]) for exe, file in zip(exes, files)]
    for run in runs:
        run.wait_ready()
    send(0)
    time.sleep(1.5)
    for run in runs:
        run.process.send_signal(signal.SIGINT)
    results = [run.result() for run in runs]
    out = [records(file.read()).encode() for file in files]
    for file in files:
        file.close()
    return [(code, data, err) for (code, _, err), data in zip(results, out)]


def own_mounts():
    """Whether the mount namespace is another than that of the system."""
    try:
        return os.readlink("/proc/self/ns/mnt") != os.readlink("/proc/1/ns/mnt")
    except PermissionError:
        # Without the rights of root on the system the mount fails, and
        # changes nothing.
        return True


def main():
    if len(sys.argv) not in (2, 3):
        sys.exit(__doc__)
    # The programs catch SIGHUP only when it is not ignored at the start.
    signal.signal(signal.SIGHUP, signal.SIG_DFL)
    exes = [sys.argv[1], (sys.argv[2:] or ["target/oracle/root/bin/tcpdump"])[0]]
    # The modules of tunnels add their fallback devices to each namespace.
    fallback = {"gre0", "gretap0", "erspan0", "sit0", "tunl0", "ip6tnl0", "ip6gre0",
                "ip_vti0", "ip6_vti0"}
    if {name for _, name in socket.if_nameindex()} - fallback != {"lo"}:
        sys.exit("run this in a network namespace of its own, see the start of the file")
    if not own_mounts():
        sys.exit("run this in a mount namespace of its own, see the start of the file")
    if subprocess.run(["mount", "-t", "sysfs", "sysfs", "/sys"]).returncode:
        sys.exit("the sysfs of the namespace cannot be mounted")
    for command in [
        # Without IPv6 the interfaces send nothing themselves.
        "sysctl -qw net.ipv6.conf.default.disable_ipv6=1",
        "ip link set lo up",
        "ip link add v0 type veth peer name v1",
        "ip link add down0 type veth peer name down1",
        "ip link set v0 up",
        "ip link set v1 up",
        # An alias, which the list of interfaces shows as v0.
        "ip addr add 10.9.9.1/24 dev v0 label v0:5",
    ]:
        subprocess.run(command.split(), check=True)
    for name in ("v1", "v0"):
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
        sock.bind((name, 0))
        PACKET_SOCKETS.append(sock)
    cases, errors = CASES, ERRORS
    # The kernel loads the module of virtual CAN itself when it has one.
    if subprocess.run("ip link add vcan0 type vcan && ip link set vcan0 mtu 2060"
                      " && ip link set vcan0 up", shell=True).returncode == 0:
        sock = socket.socket(socket.AF_CAN, socket.SOCK_RAW, socket.CAN_RAW)
        sock.setsockopt(socket.SOL_CAN_RAW, CAN_RAW_FD_FRAMES, 1)
        sock.setsockopt(socket.SOL_CAN_RAW, CAN_RAW_XL_FRAMES, 1)
        sock.bind(("vcan0",))
        CAN_SOCKETS.append(sock)
        cases, errors = CASES + CAN_CASES, ERRORS + CAN_ERRORS
    else:
        missing("can", "no virtual CAN")
    # The kernel loads the modules of tunnels itself when it has them.
    if subprocess.run(" && ".join(TUNNELS), shell=True).returncode == 0:
        TUNNEL_PEERS.extend(["10.7.1.2", "10.7.2.2"])
        cases, errors = cases + TUNNEL_CASES, errors + TUNNEL_ERRORS
    else:
        missing("tunnels", "no tunnels")

    bad = [args for args in errors
           if not compare(args, *(Run(exe, args).result() for exe in exes))]
    total = len(errors) + len(cases) + len(SELECTED) + len(TAGGED)
    command = nft()
    if command and all(subprocess.run([*command, *rule.split()]).returncode == 0
                       for rule in NETFILTER_RULES):
        bad += [args for args in NETFILTER_ERRORS
                if not compare(args, *(Run(exe, args).result() for exe in exes))]
        for args in NETFILTER_CASES:
            results = [netfilter_capture(exe, args) for exe in exes]
            if not compare(args, *results):
                bad.append(args)
            elif not results[1][1].strip():
                # A kernel without the logger of netfilter drops the
                # messages without a word.
                print("NO PACKETS", " ".join(args))
                bad.append(args)
        total += len(NETFILTER_ERRORS) + len(NETFILTER_CASES)
    else:
        missing("netfilter", "no netfilter")
    bad += [args for args in USB_ERRORS
            if not compare(args, *(Run(exe, args).result() for exe in exes))]
    total += len(USB_ERRORS)
    try:
        open("/dev/usbmon0", "rb").close()
        usb = True
    except OSError:
        usb = False
    if usb:
        usb_cases = USB_ONCE + USB_CASES if usb_devices() else USB_ONCE
        if not usb_devices():
            print("no USB devices")
        for args in usb_cases:
            if not compare(args, *(usb_capture(exe, args) for exe in exes)):
                bad.append(args)
        total += len(usb_cases)
    else:
        missing("usbmon", "no usbmon")
    # The module of mac80211_hwsim has to be loaded with radios=0 before.
    if make_radios():
        bad += [args for args in WIRELESS_ERRORS
                if not compare(args, *(Run(exe, args).result() for exe in exes))]
        args = ["-i", "wlan0", "-I"]
        ours, theirs = (Run(exe, args, NO_RIGHTS).result() for exe in exes)
        if not compare(args, ours, theirs) or b"not permitted" not in theirs[2]:
            bad.append([*NO_RIGHTS, *args])
        for args, setup in [(MON0_BUSY, "ip link add mon0 type dummy"), (DOWN, None)]:
            if setup:
                subprocess.run(setup, shell=True, check=True)
            (ours, our_left), (theirs, their_left) = (alone(exe, args) for exe in exes)
            print(f"{' '.join(args)} leaves monitor interfaces,"
                  f" {their_left} the original and {our_left} the port")
            if not compare(args, ours, theirs) or our_left != their_left:
                bad.append(args)
            if setup:
                subprocess.run("ip link del mon0", shell=True, check=True)
        failed = wireless_captures(exes, WIRELESS_CASES)
        if failed:
            print(f"{len(failed)} cases again")
            failed = wireless_captures(exes, failed)
        bad += failed
        total += len(WIRELESS_ERRORS) + 3 + len(WIRELESS_CASES)
        if monitors():
            print("LEFT BEHIND", " ".join(monitors()))
            bad.append(["monitor interfaces left behind"])
            for name in monitors():
                delete_monitor(name)
    else:
        missing("wireless", "no wireless")
    ours, theirs = signals(exes)
    # Both programs end the same way also when the signals kill them.
    if not compare(SIGNALS, ours, theirs) or b"packets captured, " not in theirs[2]:
        bad.append(SIGNALS)
    ours, theirs = nano_files(exes)
    if not compare(NANO, ours, theirs) or not theirs[1].startswith(b"magic 4d3cb2a1"):
        bad.append(NANO)
    total += 2
    # A series can fall on the end of a block, and then the counters of -c
    # depend on the moment. Only such a case runs again.
    failed = captures(exes, cases)
    for _ in range(2):
        again = [args for args in failed if "-c" in args]
        if not again:
            break
        print(f"{len(again)} cases with -c again")
        failed = [args for args in failed if "-c" not in args] + captures(exes, again)
    bad += failed
    print(f"{total - len(bad)} of {total} the same as the original")
    sys.exit(bool(bad))


PACKET_SOCKETS = []
CAN_SOCKETS = []
TUNNEL_PEERS = []
WIRELESS_SOCKETS = []

if __name__ == "__main__":
    main()
