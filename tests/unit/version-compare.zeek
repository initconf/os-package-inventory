# @TEST-DOC: Package version comparator: OpenSSL letter suffixes, RHEL z-streams, Ubuntu rebuilds, Debian suffixes; upstream/distro split and lookup keys.
# @TEST-EXEC: ZEEKPATH=$ZEEKPATH:$PACKAGE zeek -b %INPUT > out
# @TEST-EXEC: btest-diff out

@load os-package-tracking
@load detect-eol-linux
@load detect-package-cve

event zeek_init()
    {
    print "=== compare_pkg_versions (upstream) ===";
    print fmt("1.1.1f vs 1.1.1n      -> %d  expect -1", PkgCVE::compare_pkg_versions("1.1.1f", "1.1.1n"));
    print fmt("1.1.1n vs 1.1.1f      -> %d  expect +1", PkgCVE::compare_pkg_versions("1.1.1n", "1.1.1f"));
    print fmt("1.1.1n vs 1.1.1n      -> %d  expect  0", PkgCVE::compare_pkg_versions("1.1.1n", "1.1.1n"));
    print fmt("3.0.7  vs 3.0.13      -> %d  expect -1 (numeric)", PkgCVE::compare_pkg_versions("3.0.7", "3.0.13"));
    print fmt("8.4p1  vs 8.9p1       -> %d  expect -1", PkgCVE::compare_pkg_versions("8.4p1", "8.9p1"));

    print "";
    print "=== compare_pkg_versions (with distro suffix) ===";
    print fmt("1.1.1f-1ubuntu2.19 vs 1.1.1f-1ubuntu2.20  -> %d  expect -1",
              PkgCVE::compare_pkg_versions("1.1.1f-1ubuntu2.19", "1.1.1f-1ubuntu2.20"));
    print fmt("1.1.1k-9.el8_8     vs 1.1.1k-9.el8_9      -> %d  expect -1",
              PkgCVE::compare_pkg_versions("1.1.1k-9.el8_8", "1.1.1k-9.el8_9"));
    print fmt("1.1.1k-7.el8       vs 1.1.1k-9.el8_8      -> %d  expect -1",
              PkgCVE::compare_pkg_versions("1.1.1k-7.el8", "1.1.1k-9.el8_8"));
    print fmt("1.1.1f-1ubuntu2.20 vs 3.0.2-0ubuntu1.10   -> %d  expect -1 (upstream wins)",
              PkgCVE::compare_pkg_versions("1.1.1f-1ubuntu2.20", "3.0.2-0ubuntu1.10"));

    print "";
    print "=== upstream_part / distro_part ===";
    print fmt("upstream of '1.1.1f-1ubuntu2.19' = '%s'", PkgCVE::upstream_part("1.1.1f-1ubuntu2.19"));
    print fmt("distro   of '1.1.1f-1ubuntu2.19' = '%s'", PkgCVE::distro_part("1.1.1f-1ubuntu2.19"));
    print fmt("upstream of '1.1.1k'             = '%s'  expect '1.1.1k'", PkgCVE::upstream_part("1.1.1k"));
    print fmt("distro   of '1.1.1k'             = '%s'  expect ''", PkgCVE::distro_part("1.1.1k"));

    print "";
    print "=== lookup_key ===";
    print fmt("rocky 8 openssl  -> %s", PkgCVE::lookup_key("rocky", "8", "openssl"));
    print fmt("ubuntu 22.04 openssh-server -> %s", PkgCVE::lookup_key("ubuntu", "22.04", "openssh-server"));
    }
