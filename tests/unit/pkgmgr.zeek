# @TEST-DOC: Package-manager version parsing (apt, libdnf User-Agents) and the plain version comparator.
# @TEST-EXEC: ZEEKPATH=$ZEEKPATH:$PACKAGE zeek -b %INPUT > out
# @TEST-EXEC: btest-diff out

@load os-package-tracking
@load detect-vulnerable-pkgmgr

event zeek_init()
    {
    print "=== compare_versions ===";
    print fmt("1.6.12 vs 1.4.8   -> %d (expect +1)", PkgMgrCVE::compare_versions("1.6.12", "1.4.8"));
    print fmt("1.4.8  vs 1.4.9   -> %d (expect -1)", PkgMgrCVE::compare_versions("1.4.8", "1.4.9"));
    print fmt("1.4.8  vs 1.4.8   -> %d (expect  0)", PkgMgrCVE::compare_versions("1.4.8", "1.4.8"));
    print fmt("1.6    vs 1.6.0   -> %d (expect  0)", PkgMgrCVE::compare_versions("1.6", "1.6.0"));
    print fmt("2.0.10 vs 1.8.2.1 -> %d (expect +1)", PkgMgrCVE::compare_versions("2.0.10", "1.8.2.1"));
    print fmt("1.0.1  vs 1.4.8   -> %d (expect -1, vulnerable to 2019-3462)", PkgMgrCVE::compare_versions("1.0.1", "1.4.8"));

    print "";
    print "=== parse_apt_version ===";
    print fmt("Debian APT-HTTP/1.3 (1.6.12ubuntu0.2) non-interactive -> %s",
              PkgMgrCVE::parse_apt_version("Debian APT-HTTP/1.3 (1.6.12ubuntu0.2) non-interactive"));
    print fmt("Debian APT-HTTP/1.3 (2.0.11) non-interactive -> %s",
              PkgMgrCVE::parse_apt_version("Debian APT-HTTP/1.3 (2.0.11) non-interactive"));
    print fmt("Debian APT-HTTP/1.3 (1.0.1) -> %s",
              PkgMgrCVE::parse_apt_version("Debian APT-HTTP/1.3 (1.0.1)"));
    print fmt("libdnf (Rocky Linux 8.10; generic; Linux.x86_64) -> %s (expect empty)",
              PkgMgrCVE::parse_apt_version("libdnf (Rocky Linux 8.10; generic; Linux.x86_64)"));

    print "";
    print "=== parse_libdnf_version ===";
    print fmt("libdnf/0.55.0 (Rocky Linux 8.10) -> %s",
              PkgMgrCVE::parse_libdnf_version("libdnf/0.55.0 (Rocky Linux 8.10)"));
    print fmt("libdnf (Rocky Linux 8.10) -> %s (expect empty - no version)",
              PkgMgrCVE::parse_libdnf_version("libdnf (Rocky Linux 8.10)"));
    }
