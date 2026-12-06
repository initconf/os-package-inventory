# @TEST-DOC: Built-in CVE table: distro/package/version cases that must or must not match, including the kernel rows. No case may print FAIL.
# @TEST-EXEC: ZEEKPATH=$ZEEKPATH:$PACKAGE zeek -b %INPUT > out
# @TEST-EXEC: ! grep -q FAIL out
# @TEST-EXEC: test "$(grep -c PASS out)" -ge 43
# @TEST-EXEC: btest-diff out

@load os-package-tracking
@load detect-eol-linux
@load detect-package-cve

function check(distro: string, dmajor: string, pkg: string,
               observed_v: string, expect_hit: bool, note: string)
    {
    local key = PkgCVE::lookup_key(distro, dmajor, pkg);
    local got_hit = F;
    local matched_cve = "";
    if ( key in PkgCVE::package_cves )
        {
        local cves = PkgCVE::package_cves[key];
        for ( idx in cves )
            {
            local c = cves[idx];
            if ( PkgCVE::row_matches(observed_v, c) )
                {
                got_hit = T;
                matched_cve = c$cve;
                break;
                }
            }
        }
    local pass = (got_hit == expect_hit);
    print fmt("  [%s]  %-26s %-32s expect=%s got=%s%s  %s",
              pass ? "PASS" : "FAIL",
              distro + " " + dmajor,
              pkg + " " + observed_v,
              expect_hit, got_hit,
              got_hit ? " (" + matched_cve + ")" : "",
              note);
    }

event zeek_init()
    {
    print "=== Distro-aware CVE table lookup ===";
    check("ubuntu", "jammy",  "openssh-server", "1:8.9p1-3ubuntu0.4",  T, "regreSSHion vulnerable");
    check("ubuntu", "jammy",  "openssh-server", "1:8.9p1-3ubuntu0.10", F, "exactly the fix");
    check("ubuntu", "jammy",  "openssh-server", "1:8.9p1-3ubuntu0.11", F, "newer than fix");
    check("rhel",   "9",      "openssh",        "8.7p1-38.el9_4.1",    T, "RHEL9 regreSSHion");
    check("rhel",   "9",      "openssh",        "8.7p1-38.el9_4.4",    F, "RHEL9 fix");
    check("rocky",  "9",      "openssh",        "8.7p1-38.el9_4.3",    T, "Rocky 9 regreSSHion");
    check("rhel",   "8",      "polkit",         "0.115-13.el8_4.1",    T, "PwnKit on RHEL8");
    check("rhel",   "8",      "polkit",         "0.115-13.el8_5.1",    F, "PwnKit fix");
    check("rhel",   "8",      "sudo",           "1.8.29-5.el8",        T, "Baron Samedit on RHEL8");
    check("rhel",   "8",      "sudo",           "1.8.29-6.el8_3.1",    F, "Baron Samedit fix");
    check("ubuntu", "focal",  "sudo",           "1.8.31-1ubuntu1.1",   T, "Baron Samedit on focal");
    check("ubuntu", "focal",  "sudo",           "1.8.31-1ubuntu1.2",   F, "Baron Samedit focal fix");
    check("debian", "11",     "policykit-1",    "0.105-31",            T, "PwnKit on bullseye");
    check("debian", "11",     "policykit-1",    "0.105-31+deb11u1",    F, "PwnKit bullseye fix");
    check("rhel",   "8",      "glibc",          "2.28-225.el8_8.1",    T, "Looney Tunables RHEL8");
    check("rhel",   "8",      "glibc",          "2.28-225.el8_8.6",    F, "Looney Tunables RHEL8 fix");
    check("debian", "11",     "liblog4j2-java", "2.14.1-1",            T, "Log4Shell unpatched");
    check("debian", "11",     "liblog4j2-java", "2.17.1-1~deb11u1",    F, "Log4Shell fully patched");
    check("ubuntu", "focal",  "openssl",        "1.1.1f-1ubuntu2.10",  T, "OpenSSL c_rehash");
    check("ubuntu", "focal",  "openssl",        "1.1.1f-1ubuntu2.13",  T, "still vuln to CVE-2024-5535 (fix: ubuntu2.23)");
    check("ubuntu", "focal",  "openssl",        "1.1.1f-1ubuntu2.23",  F, "OpenSSL fully patched");
    # xz backdoor: only 5.6.0 and 5.6.1 match; older versions and the
    # reverted ones are clean.
    check("debian", "sid",    "xz-utils",       "5.6.1-1",             T, "xz backdoor CVE-2024-3094");
    check("debian", "sid",    "xz-utils",       "5.6.0-0.2",           T, "xz backdoor, first affected upload");
    check("debian", "sid",    "xz-utils",       "5.4.5-0.3",           F, "xz before the backdoor");
    check("debian", "sid",    "xz-utils",       "5.6.1+really5.4.5-1", F, "xz reverted in sid");
    check("debian", "sid",    "xz-utils",       "5.6.2-2",             F, "xz clean upstream release");
    check("fedora", "41",     "xz",             "5.6.1-1.fc41.x86_64", T, "xz backdoor on rawhide");
    check("fedora", "41",     "xz",             "5.4.6-3.fc41.x86_64", F, "xz reverted on Fedora");
    check("fedora", "41",     "xz",             "5.6.2-1.fc41.x86_64", F, "xz clean upstream release");
    check("ubuntu", "jammy",  "kernel-image",   "5.15.0-1",            F, "no rule for this package");

    print "";
    print "=== Kernel CVEs (Copy Fail / Dirty Frag) ===";
    check("debian", "12",     "linux-image-amd64", "6.1.140-1",        T, "Copy Fail vuln on bookworm");
    check("debian", "12",     "linux-image-amd64", "6.1.170-3",        F, "bookworm fully patched");
    check("debian", "11",     "linux-image-amd64", "5.10.250-1",       T, "Copy Fail vuln on bullseye");
    check("debian", "11",     "linux-image-amd64", "5.10.251-4",       F, "bullseye fully patched");
    check("rhel",   "9",      "kernel",            "5.14.0-611.50.1.el9_7", T, "RHEL9 Copy Fail");
    check("rhel",   "9",      "kernel",            "5.14.0-611.55.1.el9_7", F, "RHEL9 Dirty Frag fix (covers Copy Fail too)");
    check("rhel",   "8",      "kernel",            "4.18.0-553.120.1.el8_10", T, "RHEL8 Copy Fail");
    check("rhel",   "8",      "kernel",            "4.18.0-553.123.2.el8_10", F, "RHEL8 Dirty Frag fix");
    check("rhel",   "10",     "kernel",            "6.12.0-124.50.1.el10_1", T, "RHEL10 Copy Fail");
    check("almalinux","9",    "kernel",            "5.14.0-611.40.1.el9_7", T, "Alma 9 Copy Fail");
    check("rocky",  "8",      "kernel",            "4.18.0-553.122.1.el8_10", T, "Rocky 8 Copy Fail");
    check("amazon", "2023",   "kernel",            "6.1.166-200.310.amzn2023", T, "AL2023 Copy Fail");
    check("amazon", "2023",   "kernel",            "6.1.170-210.320.amzn2023", F, "AL2023 Dirty Frag fix");

    print "";
    print "=== Z-stream micro-rebuild compare (regression) ===";
    # OSV publishes fixed_in as upstream-pristine "X-NN.elM"; observed
    # versions in the wild are often Rocky/Alma z-stream rebuilds
    # "X-NN.J.elM_K". The comparator must treat NN.J as newer than NN.
    local cmp1 = PkgCVE::compare_pkg_versions("5.32.1-481.1.el9_6.x86_64",
                                              "5.32.1-481.el9");
    print fmt("  [%s]  perl-libs zstream rebuild expect>=0 got=%d",
              cmp1 >= 0 ? "PASS" : "FAIL", cmp1);
    local cmp2 = PkgCVE::compare_pkg_versions("5.32.1-481.el9",
                                              "5.32.1-481.1.el9_6");
    print fmt("  [%s]  pristine vs rebuild       expect<0  got=%d",
              cmp2 < 0 ? "PASS" : "FAIL", cmp2);
    }
