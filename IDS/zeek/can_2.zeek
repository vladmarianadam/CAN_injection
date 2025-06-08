module CAN;

export {
    redef enum Log::ID += { CAN_ALERT };
}

type Info: record {
    ts: time &log;
    src: addr &log;
    can_id: string &log;
    msg: string &log;
};

event zeek_init()
{
    Log::create_stream(CAN::CAN_ALERT,
        [$columns=Info,
         $path="can_alerts"]);
}

event udp_contents(c: connection, is_orig: bool, contents: string)
{
    print fmt("UDP packet: orig_p=%s resp_p=%s len=%d", c$id$orig_p, c$id$resp_p, |contents|);
    
    if ( c$id$resp_p == 9999/udp && |contents| >= 2 ) {
        local b0 = to_count(sub_bytes(contents, 0, 1));
        local b1 = to_count(sub_bytes(contents, 1, 1));
        local can_id = fmt("%04x", b1 * 256 + b0);

        local msg = "";
        if ( can_id == "02a4" ) {
            msg = fmt("CAN Injection Detected: ID 0x%s", can_id);
        } else {
            msg = fmt("CAN packet observed: ID 0x%s", can_id);
        }

        local alert_entry: Info = [
            $ts = network_time(),
            $src = c$id$orig_h,
            $can_id = can_id,
            $msg = msg
        ];
        Log::write(CAN::CAN_ALERT, alert_entry);
    }
}