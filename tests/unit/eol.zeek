# @TEST-DOC: End-of-life lookup: version recovery from libdnf names, edition words, lookup keys, and every severity bucket, evaluated at a fixed date.
# @TEST-EXEC: ZEEKPATH=$ZEEKPATH:$PACKAGE zeek -b %INPUT > out
# @TEST-EXEC: btest-diff out

@load os-package-tracking
@load detect-eol-linux

event zeek_init()
    {
    # A fixed date (2027-01-01 UTC), so the day counts below never change.
    local now = double_to_time(1798761600.0);
    print "=== recover_version_from_os ===";
    print fmt("Rocky Linux 8.10        -> %s", EOLLinux::recover_version_from_os("Rocky Linux 8.10"));
    print fmt("AlmaLinux 9.7           -> %s", EOLLinux::recover_version_from_os("AlmaLinux 9.7"));
    print fmt("Fedora Linux 41         -> %s", EOLLinux::recover_version_from_os("Fedora Linux 41"));
    print fmt("CentOS Linux 8          -> %s", EOLLinux::recover_version_from_os("CentOS Linux 8"));
    print fmt("Ubuntu                  -> %s", EOLLinux::recover_version_from_os("Ubuntu"));
    print fmt("Debian                  -> %s", EOLLinux::recover_version_from_os("Debian"));
    print fmt("Red Hat Enterprise 9.4  -> %s", EOLLinux::recover_version_from_os("Red Hat Enterprise Linux 9.4"));

    print "";
    print "=== looks_like_edition ===";
    print fmt("generic     -> %s", EOLLinux::looks_like_edition("generic"));
    print fmt("workstation -> %s", EOLLinux::looks_like_edition("workstation"));
    print fmt("noble       -> %s", EOLLinux::looks_like_edition("noble"));
    print fmt("8.10        -> %s", EOLLinux::looks_like_edition("8.10"));

    print "";
    print "=== eol_lookup_key (RHEL family truncates) ===";
    print fmt("rocky 8.10  -> %s", EOLLinux::eol_lookup_key("rocky", "8.10"));
    print fmt("rocky 9     -> %s", EOLLinux::eol_lookup_key("rocky", "9"));
    print fmt("almalinux 9.7 -> %s", EOLLinux::eol_lookup_key("almalinux", "9.7"));
    print fmt("ubuntu focal -> %s", EOLLinux::eol_lookup_key("ubuntu", "focal"));
    print fmt("ubuntu 20.04 -> %s", EOLLinux::eol_lookup_key("ubuntu", "20.04"));

    print "";
    print "=== check_eol (representative cases) ===";
    local r1 = EOLLinux::check_eol("centos", "8", now);
    print fmt("centos 8     -> is_eol=%s eol_date=%s severity=%s status=%s",
              r1$is_eol, r1$eol_date, r1$severity, r1$support_status);
    local r2 = EOLLinux::check_eol("rocky", "8.10", now);
    print fmt("rocky 8.10   -> is_eol=%s eol_date=%s severity=%s status=%s",
              r2$is_eol, r2$eol_date, r2$severity, r2$support_status);
    local r3 = EOLLinux::check_eol("ubuntu", "focal", now);
    print fmt("ubuntu focal -> is_eol=%s eol_date=%s severity=%s status=%s days_past=%d",
              r3$is_eol, r3$eol_date, r3$severity, r3$support_status, r3$days_past_eol);
    local r4 = EOLLinux::check_eol("ubuntu", "xenial", now);
    print fmt("ubuntu xenial-> is_eol=%s eol_date=%s severity=%s status=%s days_past=%d",
              r4$is_eol, r4$eol_date, r4$severity, r4$support_status, r4$days_past_eol);
    local r5 = EOLLinux::check_eol("windows", "6.1", now);
    print fmt("windows 6.1  -> is_eol=%s eol_date=%s severity=%s status=%s days_past=%d",
              r5$is_eol, r5$eol_date, r5$severity, r5$support_status, r5$days_past_eol);
    local r6 = EOLLinux::check_eol("ubuntu", "noble", now);
    print fmt("ubuntu noble -> is_eol=%s eol_date=%s severity=%s status=%s",
              r6$is_eol, r6$eol_date, r6$severity, r6$support_status);
    local r7 = EOLLinux::check_eol("arch", "", now);
    print fmt("arch (rolling)-> is_eol=%s eol_date=%s severity=%s status=%s",
              r7$is_eol, r7$eol_date, r7$severity, r7$support_status);
    }
