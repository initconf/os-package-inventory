# @TEST-DOC: track_hosts = LOCAL_HOSTS with a local network that covers only some clients: the others leave no rows, for the Unix trackers and for the Windows one.
#
# @TEST-EXEC: package-without-table pkg
# @TEST-EXEC: zeek -b -C -r $TRACES/package-managers.pcap ./pkg %INPUT
# @TEST-EXEC: zeek-cut host os version < os_info.log > os_info.out
# @TEST-EXEC: zeek-cut host package < package_info.log > package_info.out
# @TEST-EXEC: btest-diff os_info.out
# @TEST-EXEC: btest-diff package_info.out

# Private address space is local by default; turn that off so that only the
# network below counts.
redef Site::private_address_space_is_local = F;
redef Site::local_nets = { 10.1.0.16/30 };   # .16 to .19
redef OSPTracking::track_hosts = LOCAL_HOSTS;
