# @TEST-DOC: The CVE table generator starts with the Python on PATH and documents its options (it is not run against the feeds here: that needs the network and about 1 GB of downloads).
#
# @TEST-REQUIRES: python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)'
# @TEST-EXEC: python3 $PACKAGE/tools/osv-to-zeek.py --help > help.out
# @TEST-EXEC: grep -q -- '--strict' help.out && grep -q -- '--output' help.out && grep -q -- '--offline' help.out
