-- Wireshark dissector for our Binary Protocol v2 (Team 9).
-- Use: wireshark -X lua_script:tools/team9_chat.lua -r results/wireshark/plaintext.pcap
--   or copy this file into Wireshark's plugins folder.
-- Only works on plaintext captures (--plaintext). With TLS on, Wireshark
-- can't see inside, which is the whole point.
local p = Proto("team9", "Team 9 Chat Protocol v2")

local types = {[0]="REQUEST", [1]="RESPONSE", [2]="PUSH", [3]="ERROR"}
local procs = {[1]="Login", [2]="ListGroups", [3]="CreateGroup", [4]="JoinGroup",
               [5]="SendMessage", [6]="LeaveGroup", [7]="AskBot", [8]="SetRole",
               [9]="Logout", [100]="NewMessage (push)"}

local f = p.fields
f.magic   = ProtoField.uint16("team9.magic", "Magic", base.HEX)
f.version = ProtoField.uint8("team9.version", "Version")
f.mtype   = ProtoField.uint8("team9.type", "Message type", base.DEC, types)
f.reqid   = ProtoField.uint32("team9.request_id", "Request ID")
f.proc    = ProtoField.uint16("team9.proc_id", "Procedure", base.DEC, procs)
f.flags   = ProtoField.uint16("team9.flags", "Flags", base.HEX)
f.seq     = ProtoField.uint32("team9.seq_num", "Sequence number")
f.len     = ProtoField.uint32("team9.payload_len", "Payload length")
f.payload = ProtoField.bytes("team9.payload", "Payload")
f.mac     = ProtoField.bytes("team9.mac", "HMAC-SHA256")

function p.dissector(buf, pinfo, tree)
    local off = 0
    while off + 20 <= buf:len() do
        local plen = buf(off + 16, 4):uint()
        local flags = buf(off + 10, 2):uint()
        local maclen = (bit.band(flags, 2) ~= 0) and 32 or 0
        local total = 20 + plen + maclen
        if off + total > buf:len() then
            pinfo.desegment_offset = off
            pinfo.desegment_len = off + total - buf:len()
            return
        end
        pinfo.cols.protocol = "TEAM9"
        local t = tree:add(p, buf(off, total))
        t:add(f.magic, buf(off, 2))
        t:add(f.version, buf(off + 2, 1))
        t:add(f.mtype, buf(off + 3, 1))
        t:add(f.reqid, buf(off + 4, 4))
        t:add(f.proc, buf(off + 8, 2))
        t:add(f.flags, buf(off + 10, 2))
        t:add(f.seq, buf(off + 12, 4))
        t:add(f.len, buf(off + 16, 4))
        if plen > 0 then t:add(f.payload, buf(off + 20, plen)) end
        if maclen > 0 then t:add(f.mac, buf(off + 20 + plen, 32)) end
        local pname = procs[buf(off + 8, 2):uint()] or "?"
        local tname = types[buf(off + 3, 1):uint()] or "?"
        pinfo.cols.info:append(" " .. tname .. " " .. pname)
        off = off + total
    end
end

for _, port in ipairs({5555, 5556, 5600}) do
    DissectorTable.get("tcp.port"):add(port, p)
end
