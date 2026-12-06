# @TEST-DOC: Regressions, driven by synthetic log events: Debian -security suite names, URL-escaped epochs, RPM names containing "-<digit>", Windows naming without a URI, the xz backdoor range (only 5.6.0 and 5.6.1 are reported), apt distro builds with backported fixes, and an end-of-life host seen on ten consecutive days becoming persistent.
#
# @TEST-EXEC: package-without-table pkg
# @TEST-EXEC: zeek -b ./pkg %INPUT
# @TEST-EXEC: zeek-cut host os version platform < os_info.log > os_info.out
# @TEST-EXEC: zeek-cut host os os_version platform package version < package_info.log > package_info.out
# @TEST-EXEC: zeek-cut host manager version cve < pkgmgr_cve.log > pkgmgr_cve.out
# @TEST-EXEC: zeek-cut host package version distro distro_major cve fixed_in severity < package_cve.log > package_cve.out
# The persistence case is relative to today, so day counts are left out.
# @TEST-EXEC: zeek-cut host distro_key version eol_date observations active_days is_persistent severity kernel_lpe_likely < eol_summary.log > eol_summary.out
# @TEST-EXEC: zeek-cut note < notice.log | sort | uniq -c | sed 's/^ *//' > notice-counts.out
# @TEST-EXEC: btest-diff os_info.out
# @TEST-EXEC: btest-diff package_info.out
# @TEST-EXEC: btest-diff pkgmgr_cve.out
# @TEST-EXEC: btest-diff package_cve.out
# @TEST-EXEC: ! grep -q -E '10\.4\.0\.(2|3)	' package_cve.out
# @TEST-EXEC: btest-diff eol_summary.out
# @TEST-EXEC: btest-diff notice-counts.out

function http(ts: double, ua: string, host: string, uri: string)
    {
    local id: conn_id = [$orig_h=10.0.0.5, $orig_p=1234/tcp, $resp_h=192.0.2.1, $resp_p=80/tcp];
    local i = HTTP::Info($ts=double_to_time(ts), $uid="Ctest", $trans_depth=1, $id=id, $user_agent=ua, $host=host, $uri=uri);
    event HTTP::log_http(i);
    }

event zeek_init() &priority=-10
    {
    local apt = "Debian APT-HTTP/1.3 (2.6.1)";
    # new-style debian-security suite name
    http(1000.0, apt, "security.debian.org", "/debian-security/dists/bookworm-security/main/binary-amd64/Packages.xz");
    # pool download with %3a epoch gets os_version from previous request
    http(1001.0, apt, "security.debian.org", "/debian-security/pool/updates/main/o/openssh/openssh-server_1%3a9.2p1-2+deb12u3_amd64.deb");
    # plain ubuntu suite, ubuntu-ports
    http(1002.0, "Debian APT-HTTP/1.3 (2.7.14build2)", "ports.ubuntu.com", "/ubuntu-ports/dists/noble/InRelease");
    # rpm name with -digit
    http(1003.0, "libdnf (Rocky Linux 8.10; generic; Linux.x86_64)", "dl.rockylinux.org", "/pub/rocky/8.10/AppStream/x86_64/os/Packages/j/java-1.8.0-openjdk-1.8.0.392.b08-4.el8.x86_64.rpm");
    # Windows naming, no uri
    local id: conn_id = [$orig_h=10.0.0.9, $orig_p=1234/tcp, $resp_h=192.0.2.1, $resp_p=80/tcp];
    event HTTP::log_http(HTTP::Info($ts=double_to_time(1004.0), $uid="Cw", $trans_depth=1, $id=id, $user_agent="Microsoft-CryptoAPI/6.1", $host="crl.microsoft.com"));

    # apt distro builds: only 2.0.2 and 1.8.2 lack the fixes (1.6.12ubuntu0.1 lacks one)
    for ( n, v in vector("2.0.2", "2.0.2ubuntu0.2", "2.0.10", "1.8.2.3", "1.6.12ubuntu0.1", "1.8.2") )
        {
        local r = OSPTracking::RequestInfo($user_agent=fmt("Debian APT-HTTP/1.3 (%s)", v));
        Log::write(OSPTracking::OS_Log, OSPTracking::OSInfo($ts=double_to_time(5.0), $host=to_addr(fmt("10.2.0.%d", n + 1)), $os="Ubuntu", $version="focal", $request=r));
        }

    # xz backdoor on Debian sid: the backdoored upload is reported, the
    # version before it and the reverted one are not.
    local xn = 0;
    for ( _, xv in vector("5.6.1-1", "5.4.5-0.3", "5.6.1+really5.4.5-1") )
        {
        Log::write(OSPTracking::Package_Log, OSPTracking::PackageInfo($ts=double_to_time(6.0),
            $host=to_addr(fmt("10.4.0.%d", ++xn)), $os="Debian", $os_version="sid",
            $package="xz-utils", $version=xv, $request=OSPTracking::RequestInfo()));
        }

    # persistence across 10 days (ubuntu 18.04 is EOL)
    local d = 0;
    while ( d < 10 )
        {
        Log::write(OSPTracking::OS_Log, OSPTracking::OSInfo($ts=double_to_time(time_to_double(current_time()) - 10 * 86400.0 + d * 86400.0), $host=10.3.0.1, $os="Ubuntu", $version="bionic"));
        ++d;
        }
    }
