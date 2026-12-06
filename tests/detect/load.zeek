# @TEST-DOC: Loading the package directory loads the tracker, the Windows tracker and the three detectors, in bare mode, without a generated CVE table; a generated table next to the scripts is picked up when present.
#
# @TEST-EXEC: package-without-table pkg
# @TEST-EXEC: zeek -b ./pkg %INPUT > without.out
# @TEST-EXEC: btest-diff without.out
# A copy of the package with a generated table in place.
# @TEST-EXEC: package-without-table copy && cp $TEST_FILES/osv-fixture.zeek copy/osv-package-cves.zeek
# @TEST-EXEC: zeek -b ./copy %INPUT > with.out
# @TEST-EXEC: btest-diff with.out

event zeek_init() &priority=-10
	{
	print "streams", OSPTracking::OS_Log in Log::active_streams, OSPTracking::Package_Log in Log::active_streams,
	    EOLLinux::LOG in Log::active_streams, EOLLinux::SUMMARY_LOG in Log::active_streams,
	    PkgMgrCVE::LOG in Log::active_streams, PkgCVE::LOG in Log::active_streams;
	print "generated table rows", |PkgCVE::osv_package_cves|, "aliases", |PkgCVE::osv_binary_sources|,
	    "generated at", PkgCVE::osv_generated_at;
	print "built-in table rows > 0", |PkgCVE::package_cves| > 0;
	print "windows mapping", "Microsoft-CryptoAPI/11.0" in OS::crypto_api_mapping;
	}
