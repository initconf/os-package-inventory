# @TEST-DOC: End to end on the synthetic trace: OS and package rows for Debian, Ubuntu (also ports and -security mirrors), Rocky, CentOS, FreeBSD and Windows; the three detectors' logs and notices; and requests that must be ignored.
#
# @TEST-EXEC: package-without-table pkg
# @TEST-EXEC: zeek -b -C -r $TRACES/package-managers.pcap ./pkg %INPUT
# @TEST-EXEC: zeek-cut host os version platform request.user_agent request.host request.uri < os_info.log > os_info.out
# @TEST-EXEC: zeek-cut host os os_version platform package version request.host < package_info.log > package_info.out
# @TEST-EXEC: zeek-cut host os version distro_key eol_date is_eol days_past_eol support_status severity < eol_info.log > eol_info.out
# @TEST-EXEC: zeek-cut host distro_key version eol_date days_past_eol observations is_persistent severity kernel_lpe_likely < eol_summary.log | sort > eol_summary.out
# @TEST-EXEC: zeek-cut host manager version cve fixed_in severity < pkgmgr_cve.log > pkgmgr_cve.out
# @TEST-EXEC: zeek-cut host package version distro distro_major cve fixed_in severity cve_count origin < package_cve.log > package_cve.out
# @TEST-EXEC: zeek-cut note src msg < notice.log > notices.out
# @TEST-EXEC: btest-diff os_info.out
# @TEST-EXEC: btest-diff package_info.out
# @TEST-EXEC: btest-diff eol_info.out
# @TEST-EXEC: btest-diff eol_summary.out
# @TEST-EXEC: btest-diff pkgmgr_cve.out
# @TEST-EXEC: btest-diff package_cve.out
# @TEST-EXEC: btest-diff notices.out
# The browser, the CryptoAPI fetch from another host name and the apt request
# for a path that is neither Debian nor Ubuntu leave no row.
# @TEST-EXEC: ! grep -q '10\.1\.0\.20' os_info.log package_info.log
# The repeated Debian release announcement is logged once.
# @TEST-EXEC: test "$(grep -c 'deb.debian.org' os_info.out)" = "1"
# The repository catalogue is not a package.
# @TEST-EXEC: ! grep -q packagesite package_info.out
