# Changelog

Versions are git tags. Each section is the message of that release's commit in
the public repository.

## 1.0.2

- Fix a test that failed on macOS and the BSDs, where wc pads its output with spaces. zkg install ran that test and stopped. No change to the scripts.

## 1.0.1

Working Version. 

## 1.0.0

First release of os-package-inventory: a passive inventory of operating
systems and installed packages, built from the plain-HTTP traffic package
managers produce, with three detectors on top.

- Tracking (based on 0xxon/zeek-os-package-tracking by Johanna Amann):
  Debian and Ubuntu (including -security and -ports mirrors), RHEL-family
  distributions through libdnf, FreeBSD, and Windows through CryptoAPI.
  Logs: os_info.log, package_info.log.
- End-of-life detector: hosts on a release past its end-of-life date, and
  the ones still seen after a week. Logs: eol_info.log, eol_summary.log.
- Package-manager detector: apt versions with known CVEs; distribution
  builds that carry a backported fix are skipped. (A libdnf/dnf5 table is
  included, but libdnf normally sends no version.)
  Log: pkgmgr_cve.log.
- Package detector: downloads of versions older than the distribution's fix,
  one row per download. CVE data comes from a table generated from OSV.dev by
  tools/osv-to-zeek.py, with a small built-in table as fallback.
  Log: package_cve.log.
- CVE rows can carry a lower bound (`introduced`), used for the xz backdoor
  so that only the affected versions are reported.
- Scripts load in bare mode. The test suite is self-contained (btest, a
  synthetic trace and its generator).
