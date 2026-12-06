# @TEST-DOC: CVE matching against a table in the generator's format (fixture): binary-to-source aliases, kernel packages named by ABI, the kernel metapackage, one collapsed row per download, the built-in table for a release the generated table does not cover, and versions that must not match.
#
# @TEST-EXEC: package-without-table pkg
# @TEST-EXEC: zeek -b ./pkg $TEST_FILES/osv-fixture.zeek %INPUT
# @TEST-EXEC: zeek-cut host package version distro distro_major fixed_in severity cve_count origin < package_cve.log > package_cve.out
# @TEST-EXEC: btest-diff package_cve.out
# Newer than every fix, a package the table does not track, and a package whose
# version only embeds a kernel version: no row.
# @TEST-EXEC: ! grep -q -E '10\.0\.0\.(4|9|10)	' package_cve.out
# One row per download, however many CVEs it is missing.
# @TEST-EXEC: test "$(wc -l < package_cve.out)" = "7"

function pkg(h: addr, os: string, osv: string, p: string, v: string)
	{
	Log::write(OSPTracking::Package_Log, OSPTracking::PackageInfo($ts=double_to_time(1000.0), $host=h,
	    $os=os, $os_version=osv, $package=p, $version=v, $request=OSPTracking::RequestInfo()));
	}

event zeek_init() &priority=-10
	{
	pkg(10.0.0.1, "Debian", "bookworm", "openssh-server", "1:9.2p1-2+deb12u3");    # binary name -> source openssh
	pkg(10.0.0.2, "Debian", "bookworm", "linux-image-6.1.0-18-amd64", "6.1.76-1");  # kernel named by ABI
	pkg(10.0.0.3, "Debian", "bookworm", "linux-image-amd64", "6.1.76-1");           # kernel metapackage alias
	pkg(10.0.0.4, "Debian", "bookworm", "bpftool", "7.1.0+6.1.192-2");              # must not match
	pkg(10.0.0.5, "Debian", "bookworm", "libssl3", "3.0.11-1~deb12u2");             # binary name -> source openssl
	pkg(10.0.0.6, "Rocky Linux", "9.4", "openssl-libs", "3.0.7-27.el9.x86_64");     # rpm sibling name
	pkg(10.0.0.7, "Ubuntu", "jammy", "openssh-server", "1:8.9p1-3ubuntu0.1");       # Ubuntu
	pkg(10.0.0.8, "Debian", "bullseye", "openssh-server", "1:8.4p1-5+deb11u1");     # built-in table (release not in the fixture)
	pkg(10.0.0.9, "Debian", "bookworm", "curl", "99.0-1");                          # newer than every fix
	pkg(10.0.0.10, "Debian", "bookworm", "nano", "7.2-1");                          # not tracked
	}
