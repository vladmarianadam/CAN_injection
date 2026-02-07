module CAN;

export {
  redef enum Log::ID += { LOG };
}

type Info: record {
  ts: time &log;
  id: addr &log;
  can_id: string &log;
  data: string &log;
};

event zeek_init() {
  Log::create_stream(CAN::LOG, [$columns=Info, $path="can_all_ids"]);
}

event udp_contents(c: connection, is_orig: bool, contents: string) {
  local hex = "";
  for (i in contents) {
    hex += fmt("%02x", |i|);
  }

  local entry: Info = [$ts=network_time(), $id=c$id$orig_h, $can_id="raw", $data=hex];
  Log::write(CAN::LOG, entry);
}
