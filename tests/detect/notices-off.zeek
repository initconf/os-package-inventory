# @TEST-DOC: raise_notice = F on all three detectors: their logs are still written, no notice is raised.
#
# @TEST-EXEC: package-without-table pkg
# @TEST-EXEC: zeek -b -C -r $TRACES/package-managers.pcap ./pkg %INPUT
# @TEST-EXEC: test -s eol_info.log && test -s pkgmgr_cve.log && test -s package_cve.log
# @TEST-EXEC: test ! -e notice.log

redef EOLLinux::raise_notice = F;
redef PkgMgrCVE::raise_notice = F;
redef PkgCVE::raise_notice = F;
