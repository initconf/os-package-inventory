# @TEST-DOC: The generator's version ordering (written from Debian Policy 5.6.12): each list below is in strictly increasing order, and every pair in it must compare that way in both directions. The expected order was checked against dpkg --compare-versions (which accepts the RPM-style pair only with a syntax warning).
#
# @TEST-REQUIRES: python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)'
# @TEST-EXEC: python3 check.py $PACKAGE/tools/osv-to-zeek.py > out
# @TEST-EXEC: btest-diff out

@TEST-START-FILE check.py
import importlib.util, itertools, sys
spec = importlib.util.spec_from_file_location("tool", sys.argv[1])
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)

ASCENDING = [
    # tilde sorts before everything, even the end of the string
    ["1.0~~", "1.0~", "1.0~rc1", "1.0", "1.0-1~bpo12+1", "1.0-1", "1.0-1+deb12u1", "1.0-1+deb12u10", "1.0+b1"],
    # numbers compare as numbers, letters before other characters
    ["1.0", "1.0a", "1.0a1", "1.0a10", "1.0+a", "1.0.1", "1.9", "1.10", "9", "10"],
    # epochs decide first
    ["9.9-9", "1:0.9", "2:0.1"],
    # distribution suffixes
    ["9.2p1-2+deb12u3", "9.2p1-2+deb12u10"],
    ["1.1.1f-1ubuntu2.19", "1.1.1f-1ubuntu2.20", "1.1.1n-0+deb11u5"],
    ["5.4.5-0.3", "5.6.0-0.2", "5.6.1-1", "5.6.1+really5.4.5-1", "5.6.2-2"],
    ["3.0.7-27.el9", "3.5.9-1.el9_9"],
]
bad = 0
pairs = 0
for row in ASCENDING:
    for (i, a), (j, b) in itertools.combinations(enumerate(row), 2):
        pairs += 1
        if tool.vercmp(a, b) != -1 or tool.vercmp(b, a) != 1:
            bad += 1
            print("WRONG ORDER:", a, b, tool.vercmp(a, b), tool.vercmp(b, a))
    for a in row:
        if tool.vercmp(a, a) != 0:
            bad += 1
            print("NOT EQUAL TO ITSELF:", a)
# leading zeros do not matter
for a, b in (("1.00", "1.0"), ("1.000-01", "1.0-1")):
    pairs += 1
    if tool.vercmp(a, b) != 0:
        bad += 1
        print("NOT EQUAL:", a, b)
print("pairs checked:", pairs, "wrong:", bad)
sys.exit(1 if bad else 0)
@TEST-END-FILE
