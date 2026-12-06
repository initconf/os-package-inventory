#!/usr/bin/env python3
"""Generate tests/Traces/package-managers.pcap (requires scapy).

    python3 make-trace.py [output.pcap]

Synthetic HTTP requests of the kind package managers send, one TCP connection
per request. Nothing here was captured: clients are in 10.1.0.0/24, servers in
the documentation range 192.0.2.0/24, timestamps start at a fixed time and
sequence numbers are fixed, so the output is the same on every run.
"""
import sys
from scapy.all import Ether, IP, TCP, Raw, wrpcap

BASE = 1798761600.0          # 2027-01-01 00:00:00 UTC
pkts = []
clock = [BASE]
sport = [40000]


def emit(p):
    p.time = clock[0]
    clock[0] += 0.001
    pkts.append(p)


def http_get(client, server, host, uri, ua, body=b"0123456789"):
    """One complete TCP connection carrying a GET and a 200 response."""
    sport[0] += 1
    sp = sport[0]
    c = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src=client, dst=server)
    s = Ether(src="02:00:00:00:00:02", dst="02:00:00:00:00:01") / IP(src=server, dst=client)
    req = ("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAccept: */*\r\n\r\n" % (uri, host, ua)).encode()
    resp = (b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: "
            + str(len(body)).encode() + b"\r\n\r\n" + body)
    cs, ss = 1000, 5000
    emit(c / TCP(sport=sp, dport=80, flags="S", seq=cs))
    emit(s / TCP(sport=80, dport=sp, flags="SA", seq=ss, ack=cs + 1))
    emit(c / TCP(sport=sp, dport=80, flags="A", seq=cs + 1, ack=ss + 1))
    emit(c / TCP(sport=sp, dport=80, flags="PA", seq=cs + 1, ack=ss + 1) / Raw(req))
    emit(s / TCP(sport=80, dport=sp, flags="A", seq=ss + 1, ack=cs + 1 + len(req)))
    emit(s / TCP(sport=80, dport=sp, flags="PA", seq=ss + 1, ack=cs + 1 + len(req)) / Raw(resp))
    emit(c / TCP(sport=sp, dport=80, flags="A", seq=cs + 1 + len(req), ack=ss + 1 + len(resp)))
    emit(c / TCP(sport=sp, dport=80, flags="FA", seq=cs + 1 + len(req), ack=ss + 1 + len(resp)))
    emit(s / TCP(sport=80, dport=sp, flags="FA", seq=ss + 1 + len(resp), ack=cs + 2 + len(req)))
    emit(c / TCP(sport=sp, dport=80, flags="A", seq=cs + 2 + len(req), ack=ss + 2 + len(resp)))
    clock[0] += 1.0


APT_BOOKWORM = "Debian APT-HTTP/1.3 (2.6.1)"
APT_BIONIC = "Debian APT-HTTP/1.3 (1.6.12ubuntu0.2)"
APT_FOCAL_OLD = "Debian APT-HTTP/1.3 (2.0.2)"
APT_NOBLE = "Debian APT-HTTP/1.3 (2.7.14build2)"
DNF_ROCKY = "libdnf (Rocky Linux 8.10; generic; Linux.x86_64)"
DNF_CENTOS = "libdnf (CentOS Linux 8; generic; Linux.x86_64)"

# 1. Debian 12: release announcement, then a download from the security mirror
#    whose epoch is URL-escaped (%3a). The package row must carry "bookworm".
http_get("10.1.0.11", "192.0.2.10", "deb.debian.org",
         "/debian/dists/bookworm/InRelease", APT_BOOKWORM)
http_get("10.1.0.11", "192.0.2.11", "security.debian.org",
         "/debian-security/dists/bookworm-security/main/binary-amd64/Packages.xz", APT_BOOKWORM)
http_get("10.1.0.11", "192.0.2.11", "security.debian.org",
         "/debian-security/pool/updates/main/o/openssh/openssh-server_1%3a9.2p1-2+deb12u3_amd64.deb",
         APT_BOOKWORM)
# The same release again: no second os_info row within the tracking interval.
http_get("10.1.0.11", "192.0.2.10", "deb.debian.org",
         "/debian/dists/bookworm/InRelease", APT_BOOKWORM)

# 2. Ubuntu 18.04 (end of life). Its apt is a distro build that carries the
#    backported fixes, so no package-manager CVE is expected.
http_get("10.1.0.12", "192.0.2.12", "archive.ubuntu.com",
         "/ubuntu/dists/bionic-updates/main/binary-amd64/Packages.xz", APT_BIONIC)

# 3. Ubuntu 20.04 with an apt version that predates two fixes.
http_get("10.1.0.13", "192.0.2.12", "archive.ubuntu.com",
         "/ubuntu/dists/focal/InRelease", APT_FOCAL_OLD)

# 4. Ubuntu 24.04 on arm64 through the ports mirror, and a package of
#    architecture "all" (no platform).
http_get("10.1.0.14", "192.0.2.13", "ports.ubuntu.com",
         "/ubuntu-ports/dists/noble/main/binary-arm64/Packages.xz", APT_NOBLE)
http_get("10.1.0.14", "192.0.2.13", "ports.ubuntu.com",
         "/ubuntu-ports/pool/main/t/tzdata/tzdata_2024a-3ubuntu1.1_all.deb", APT_NOBLE)

# 5. Rocky Linux 8.10: an RPM whose name contains "-<digit>".
http_get("10.1.0.15", "192.0.2.14", "dl.rockylinux.org",
         "/pub/rocky/8.10/AppStream/x86_64/os/Packages/j/java-1.8.0-openjdk-1.8.0.392.b08-4.el8.x86_64.rpm",
         DNF_ROCKY)

# 6. CentOS Linux 8 (end of life), metadata only.
http_get("10.1.0.16", "192.0.2.15", "mirror.centos.org",
         "/centos/8/BaseOS/x86_64/os/repodata/repomd.xml", DNF_CENTOS)

# 7. FreeBSD: an update check, then a package from the pkg repository.
http_get("10.1.0.17", "192.0.2.16", "update.freebsd.org",
         "/13.2-RELEASE/amd64/latest.ssl", "freebsd-update (fetch, 13.2-RELEASE)")
http_get("10.1.0.17", "192.0.2.17", "pkg.freebsd.org",
         "/FreeBSD:13:amd64/latest/All/curl-8.5.0.txz", "pkg/1.20.9")
http_get("10.1.0.17", "192.0.2.17", "pkg.freebsd.org",
         "/FreeBSD:13:amd64/latest/packagesite.txz", "pkg/1.20.9")

# 8. Windows: certificate revocation list fetches.
http_get("10.1.0.18", "192.0.2.18", "crl.microsoft.com",
         "/pki/crl/products/MicRooCerAut2011_2011_03_22.crl", "Microsoft-CryptoAPI/6.1")
http_get("10.1.0.19", "192.0.2.18", "crl.microsoft.com",
         "/pki/crl/products/MicRooCerAut2011_2011_03_22.crl", "Microsoft-CryptoAPI/10.0")

# 9. Must be ignored: a browser, a CryptoAPI fetch from another host name, and
#    an apt request for a path that is neither Debian nor Ubuntu.
http_get("10.1.0.20", "192.0.2.19", "www.example.org", "/index.html",
         "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0")
http_get("10.1.0.20", "192.0.2.19", "ctldl.example.org", "/roots.crl", "Microsoft-CryptoAPI/10.0")
http_get("10.1.0.20", "192.0.2.19", "repo.example.org",
         "/custom/dists/stable/InRelease", APT_BOOKWORM)

wrpcap(sys.argv[1] if len(sys.argv) > 1 else "package-managers.pcap", pkts)
