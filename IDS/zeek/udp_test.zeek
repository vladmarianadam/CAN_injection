@load base/frameworks/analyzer
@load base/frameworks/packet-filter

module CAN;

export {
    redef enum Log::ID += { CAN_ALERT };
}

type Info: record {
    ts: time &log;
    id: addr &log;
    msg: string &log;
};

# Disable VXLAN analyzer and set snaplen
redef Analyzer::disable_analyzers += { "VXLAN" };
redef PacketFilter::snaplen = 65535;

event zeek_init() {
    Log::create_stream(CAN::CAN_ALERT, [$columns=Info, $path="can_alerts"]);
    print ">>> Zeek initialized. Monitoring UDP port 4789 for CAN injection...";
}

event udp_contents(c: connection, is_orig: bool, contents: string) {
    if (c$id$resp_p == 4789/udp && |contents| >= 2) {
        if (sub_bytes(contents, 0, 2) == "\xa4\x02") {
            local alert: Info = [$ts=network_time(), $id=c$id$orig_h, $msg="CAN Injection Detected: ID 0x2A4"];
            Log::write(CAN::CAN_ALERT, alert);
        }
    }
}
