-- WirelessHART (IEC 62591) dissector for Wireshark.
--
-- Originally from Sam Roberts' post on wireshark-dev
-- (https://www.wireshark.org/lists/wireshark-dev/201107/msg00040.html),
-- packaged by Reid Wightman.
--
-- WirelessHART frames are IEEE 802.15.4 frames. Wireshark's built-in
-- 802.15.4 ("wpan") dissector decodes the MAC header (sequence number,
-- network ID, addresses) and the FCS when present; this plugin decodes what wpan
-- hands over as payload:
--
--   [DLPDU specifier (1)] [DLPDU payload (n)] [MIC (4)]
--
-- so it works with any standard 802.15.4 sniffer (link types 195, 230, 283).
--
-- Byte order: the 802.15.4 header is little-endian (handled by wpan); the
-- WirelessHART fields below are big-endian.
--
-- NPDU PAYLOAD DECRYPTION (v1, added 2026-12-11)
-- ---------------------------------------------
-- Data frames carry an AES-128 CCM* enciphered NPDU payload (HCF_SPEC-085
-- section 9.1.3). Give this plugin the network's JOIN KEY in
-- Edit > Preferences > Protocols > WIHART and it will:
--   * decrypt the join handshake with the join key,
--   * harvest the session keys the Network Manager delivers (command 963), and
--   * decrypt the operational (session-keyed) traffic automatically.
-- Session keys are only ever sent inside the (join-key-encrypted) join
-- handshake, so a capture must include the device's join for its operational
-- traffic to decrypt. For captures without the join you can paste session keys
-- directly in the same preferences page.
--
-- The cipher is implemented in pure Lua (no external modules), so it loads on
-- any Wireshark build. A one-time AES self-test runs at load; if it fails,
-- decryption is cleanly disabled and the rest of the dissector is unaffected.

local wihart = Proto("wihart", "WirelessHART")

local MIC_LEN = 4
local NPDU_MIN = 10 -- control, ttl, asn(2), graph id(2), dst(2), src(2)

-- Bit extraction without the `&` operator, so the plugin loads on both
-- Lua 5.2 (Wireshark <= 4.2) and Lua 5.4 (Wireshark >= 4.4).
local function bits(v, shift, width)
    return math.floor(v / 2^shift % 2^width)
end

-- ===========================================================================
-- Pure-Lua crypto: AES-128 (encrypt only) + CCM*.
-- No bit library or native bitwise operators are used, so this is portable
-- across every Lua version Wireshark ships. Only a few data frames per capture
-- are decrypted, so speed is a non-issue.
-- ===========================================================================

-- XOR of two bytes (0-255), no bit library. A 16x16 nibble table (built once
-- with a slow bit loop) makes each byte XOR two lookups, fast enough for AES.
local XOR4 = {}
do
    local function raw(a, b)
        local r, p = 0, 1
        for _ = 1, 4 do
            local x, y = a % 2, b % 2
            if x ~= y then r = r + p end
            a, b, p = (a - x) / 2, (b - y) / 2, p * 2
        end
        return r
    end
    for a = 0, 15 do for b = 0, 15 do XOR4[a * 16 + b + 1] = raw(a, b) end end
end
local function bxor(a, b)
    return XOR4[(math.floor(a / 16)) * 16 + math.floor(b / 16) + 1] * 16
        + XOR4[(a % 16) * 16 + (b % 16) + 1]
end

-- AES S-box.
local SBOX = {}
do
    local hex =
        "637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0" ..
        "b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b275" ..
        "09832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cf" ..
        "d0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2" ..
        "cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdb" ..
        "e0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08" ..
        "ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9e" ..
        "e1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16"
    for i = 1, 256 do
        SBOX[i] = tonumber(hex:sub(i * 2 - 1, i * 2), 16)
    end
end
local RCON = { 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36 }

-- GF(2^8) multiply-by-2.
local function xtime(a)
    a = a * 2
    if a >= 256 then a = bxor(a - 256, 0x1b) end
    return a
end

-- Key expansion: key is a table of 16 bytes (1..16). Returns 44 words,
-- each a 4-byte table.
local function key_expand(key)
    local w = {}
    for i = 0, 3 do
        w[i] = { key[i * 4 + 1], key[i * 4 + 2], key[i * 4 + 3], key[i * 4 + 4] }
    end
    for i = 4, 43 do
        local t = { w[i - 1][1], w[i - 1][2], w[i - 1][3], w[i - 1][4] }
        if i % 4 == 0 then
            t = { t[2], t[3], t[4], t[1] }                 -- RotWord
            for j = 1, 4 do t[j] = SBOX[t[j] + 1] end      -- SubWord
            t[1] = bxor(t[1], RCON[i / 4])
        end
        w[i] = {}
        for j = 1, 4 do w[i][j] = bxor(w[i - 4][j], t[j]) end
    end
    return w
end

-- Encrypt one 16-byte block. `blk` and the result are tables of 16 bytes
-- (1..16), column-major state the same way as FIPS-197.
local function aes_encrypt_block(w, blk)
    -- state st[r][c], r,c in 0..3; byte at blk[r + 4c + 1]
    local st = {}
    for r = 0, 3 do
        st[r] = {}
        for c = 0, 3 do st[r][c] = blk[r + 4 * c + 1] end
    end
    local function add_round_key(rnd)
        for c = 0, 3 do
            for r = 0, 3 do
                st[r][c] = bxor(st[r][c], w[rnd * 4 + c][r + 1])
            end
        end
    end
    add_round_key(0)
    for rnd = 1, 9 do
        for r = 0, 3 do for c = 0, 3 do st[r][c] = SBOX[st[r][c] + 1] end end
        for r = 1, 3 do                                    -- ShiftRows
            local row = st[r]
            local n = {}
            for c = 0, 3 do n[c] = row[(c + r) % 4] end
            st[r] = n
        end
        for c = 0, 3 do                                    -- MixColumns
            local a0, a1, a2, a3 = st[0][c], st[1][c], st[2][c], st[3][c]
            st[0][c] = bxor(bxor(xtime(a0), bxor(xtime(a1), a1)), bxor(a2, a3))
            st[1][c] = bxor(bxor(a0, xtime(a1)), bxor(bxor(xtime(a2), a2), a3))
            st[2][c] = bxor(bxor(a0, a1), bxor(xtime(a2), bxor(xtime(a3), a3)))
            st[3][c] = bxor(bxor(bxor(xtime(a0), a0), a1), bxor(a2, xtime(a3)))
        end
        add_round_key(rnd)
    end
    for r = 0, 3 do for c = 0, 3 do st[r][c] = SBOX[st[r][c] + 1] end end
    for r = 1, 3 do
        local row = st[r]
        local n = {}
        for c = 0, 3 do n[c] = row[(c + r) % 4] end
        st[r] = n
    end
    add_round_key(10)
    local out = {}
    for c = 0, 3 do for r = 0, 3 do out[r + 4 * c + 1] = st[r][c] end end
    return out
end

-- Byte-string <-> byte-table helpers.
local function s2b(s)
    local t = {}
    for i = 1, #s do t[i] = s:byte(i) end
    return t
end
local function b2s(t, n)
    local c = {}
    for i = 1, (n or #t) do c[i] = string.char(t[i]) end
    return table.concat(c)
end
local function xor_str(a, b) -- xor two equal-prefix byte strings over #b
    local out = {}
    for i = 1, #b do out[i] = string.char(bxor(a:byte(i), b:byte(i))) end
    return table.concat(out)
end

-- CCM* decrypt. key/nonce/aad/ct/mic are byte strings. nonce is 13 bytes,
-- mic is 4 bytes (M=4), L=2. Returns plaintext string if the MIC verifies,
-- else nil.
local WCACHE = {}   -- key string -> expanded key schedule
local function ccm_star_decrypt(key, nonce, aad, ct, mic)
    if #key ~= 16 or #nonce ~= 13 or #mic ~= 4 then return nil end
    local w = WCACHE[key]
    if not w then w = key_expand(s2b(key)); WCACHE[key] = w end
    local M, L = 4, 2
    local function E(block_str) return b2s(aes_encrypt_block(w, s2b(block_str)), 16) end
    local function ctr_block(i)
        return string.char(L - 1) .. nonce .. string.char(math.floor(i / 256), i % 256)
    end
    -- decrypt payload with CTR starting at block 1
    local S0 = E(ctr_block(0))
    local pt = {}
    local nblk = math.floor((#ct + 15) / 16)
    for bi = 0, nblk - 1 do
        local chunk = ct:sub(bi * 16 + 1, bi * 16 + 16)
        pt[#pt + 1] = xor_str(E(ctr_block(1 + bi)), chunk)
    end
    pt = table.concat(pt)
    -- CBC-MAC over (aad, pt)
    local adata = (#aad > 0) and 1 or 0
    local flags = adata * 64 + ((M - 2) / 2) * 8 + (L - 1)
    local lm = #pt
    local B0 = string.char(flags) .. nonce .. string.char(math.floor(lm / 256), lm % 256)
    local X = E(B0)
    if adata == 1 then
        local enc = string.char(math.floor(#aad / 256), #aad % 256) .. aad
        while #enc % 16 ~= 0 do enc = enc .. "\0" end
        for bi = 0, #enc / 16 - 1 do
            X = E(xor_str(X, enc:sub(bi * 16 + 1, bi * 16 + 16)))
        end
    end
    local m = pt
    while #m % 16 ~= 0 do m = m .. "\0" end
    for bi = 0, #m / 16 - 1 do
        X = E(xor_str(X, m:sub(bi * 16 + 1, bi * 16 + 16)))
    end
    local tag = xor_str(X:sub(1, M), S0:sub(1, M))
    if tag == mic then return pt end
    return nil
end

-- One-time AES self-test (FIPS-197 AES-128 vector). Gates all decryption.
local CRYPTO_OK = false
do
    local ok, res = pcall(function()
        local key = {}
        for i = 0, 15 do key[i + 1] = i end
        local pt = { 0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff }
        local w = key_expand(key)
        local ct = aes_encrypt_block(w, pt)
        local exp = { 0x69,0xc4,0xe0,0xd8,0x6a,0x7b,0x04,0x30,0xd8,0xcd,0xb7,0x80,0x70,0xb4,0xc5,0x5a }
        for i = 1, 16 do if ct[i] ~= exp[i] then return false end end
        return true
    end)
    CRYPTO_OK = ok and res == true
end

-- ===========================================================================
-- Key store + preferences
-- ===========================================================================

-- join_keys[netid]   = 16-byte key string
-- session_keys[netid] = array of 16-byte key strings (harvested + manual)
local join_keys = {}
local session_keys = {}
local seen_session = {}          -- netid -> { [keyhex]=true } to dedupe
-- reconstructed-counter memory: ctr_hi[netid.."/"..srchex] = last full counter
local ctr_hi = {}
local pref_key = {}              -- netid/srchex -> key string that last worked
local frame_dec = {}            -- pinfo.number -> { pt=..., status=... } (success cache)

local function hex2bin(h)
    h = h:gsub("%s", "")
    if #h ~= 32 or h:match("[^%x]") then return nil end
    local t = {}
    for i = 1, 32, 2 do t[#t + 1] = string.char(tonumber(h:sub(i, i + 1), 16)) end
    return table.concat(t)
end

-- Network IDs are usually entered in decimal (as the gateway shows them), but
-- accept 0x-prefixed or bare hex too.
local function parse_netid(s)
    s = s:gsub("%s", "")
    if s:match("^0[xX]") then return tonumber(s) end
    return tonumber(s, 10) or tonumber(s, 16)
end

local function add_session_key(netid, keybin)
    if not keybin then return end
    local h = keybin:gsub(".", function(c) return string.format("%02x", c:byte()) end)
    seen_session[netid] = seen_session[netid] or {}
    if seen_session[netid][h] then return end
    seen_session[netid][h] = true
    session_keys[netid] = session_keys[netid] or {}
    table.insert(session_keys[netid], keybin)
end

-- Parse the two preference strings. Format: "netid=keyhex; netid=keyhex; ...".
local function reparse_prefs()
    join_keys = {}
    for entry in (wihart.prefs.join_keys or ""):gmatch("[^;,\n]+") do
        local id, key = entry:match("([^=]+)=(.+)")
        if id and key then
            local n, k = parse_netid(id), hex2bin(key)
            if n and k then join_keys[n] = k end
        end
    end
    -- Manual session keys from the preference (for captures without the join).
    -- Harvested keys are not stored here; they are re-collected from the join
    -- handshake on the next dissection pass.
    for entry in (wihart.prefs.session_keys or ""):gmatch("[^;,\n]+") do
        local id, key = entry:match("([^=]+)=(.+)")
        if id and key then
            local n, k = parse_netid(id), hex2bin(key)
            if n and k then add_session_key(n, k) end
        end
    end
end

-- ===========================================================================
-- Fields
-- ===========================================================================

local f = wihart.fields

local wpan_dst_pan = Field.new("wpan.dst_pan")

local eui64 = { [0] = "no", "yes" }
local priority = { [0] = "alarm", "normal", "process data", "command" }
local netkey = { [0] = "false", "true" }
local pkttype = { [0] = "ack", "advertise", "keep alive", "disconnect", [7] = "data" }
local nickname = { [0xF980] = "Network Manager", [0xF981] = "Gateway" }
local sectype = { [0] = "session", "join", "handheld" }

-- Device model catalog (shared with MeshLens). Optional: a tab-separated file
-- "wihart_devices.tsv"  (mfr<TAB>devtype<TAB>manufacturer<TAB>model)  generated
-- from the HART DD library by build_wihart_catalog.py. Drop it next to this
-- plugin (or in the Wireshark profile dir) and Command 0 shows the device
-- model. If the file is absent the dissector behaves exactly as before.
local dev_catalog = {}
local function load_dev_catalog()
    local cands = {}
    local function add(ok, p) if ok and p and p ~= "" then cands[#cands + 1] = p end end
    local function try(fn) return pcall(fn) end
    add(try(function() return Dir.personal_plugins_path() .. "/wihart_devices.tsv" end))
    add(try(function() return Dir.global_plugins_path() .. "/wihart_devices.tsv" end))
    add(try(function() return persconffile_path("wihart_devices.tsv") end))
    for _, path in ipairs(cands) do
        local fh = io.open(path, "r")
        if fh then
            for line in fh:lines() do
                local mfr, dev, mname, model = line:match("^(%x+)\t(%x+)\t([^\t]*)\t(.*)$")
                if mfr and dev then
                    model = (model or ""):gsub("\r$", "")
                    local key = string.format("%04x/%04x", tonumber(mfr, 16), tonumber(dev, 16))
                    dev_catalog[key] = { mfr = mname or "", model = model }
                end
            end
            fh:close()
            break
        end
    end
end
pcall(load_dev_catalog)

local function channel_list(tvb, off, n)
    local chans = {}
    for i = 0, n - 1 do
        local b = tvb(off + i, 1):uint()
        for bit = 0, 7 do
            if bits(b, bit, 1) == 1 then chans[#chans + 1] = 11 + i * 8 + bit end
        end
    end
    if #chans == 0 then return "none" end
    local parts, first = {}, 1
    for i = 1, #chans do
        if i == #chans or chans[i + 1] ~= chans[i] + 1 then
            parts[#parts + 1] = (i == first) and tostring(chans[i])
                or (chans[first] .. "-" .. chans[i])
            first = i + 1
        end
    end
    return table.concat(parts, ", ")
end

f.netid                = ProtoField.uint16("wihart.netid", "Network ID", base.DEC)
f.dlpduspec            = ProtoField.uint8("wihart.dlpduspec", "DLPDU specifier", base.HEX)
f.dlpduspec_priority   = ProtoField.uint8("wihart.dlpduspec.priority", "priority", base.HEX, priority, 0x30)
f.dlpduspec_netkey     = ProtoField.uint8("wihart.dlpduspec.netkey", "network key", base.DEC, netkey, 0x08)
f.dlpduspec_type       = ProtoField.uint8("wihart.dlpduspec.pkttype", "packet type", base.HEX, pkttype, 0x07)
f.dlpdudata            = ProtoField.bytes("wihart.dlpdudata", "dlpdudata")
f.mic                  = ProtoField.uint32("wihart.mic", "message integrity code", base.HEX)

-- advertise
f.adv_slot             = ProtoField.uint64("wihart.advertise.slot", "absolute slot number", base.DEC)
f.adv_joinctl          = ProtoField.uint8("wihart.advertise.joinctl", "join control", base.HEX)
f.adv_mapsz            = ProtoField.uint8("wihart.advertise.chanmapsz", "active channels", base.DEC)
f.adv_map              = ProtoField.bytes("wihart.advertise.chanmap", "channel map")
f.adv_graphid          = ProtoField.uint16("wihart.advertise.graphid", "graph id", base.HEX)
f.adv_framecnt         = ProtoField.uint8("wihart.advertise.superframecount", "number of superframes", base.DEC)
f.adv_frameid          = ProtoField.uint8("wihart.advertise.frameid", "superframe id", base.DEC)
f.adv_framesz          = ProtoField.uint16("wihart.advertise.framesz", "superframe number of slots", base.DEC)
f.adv_linkcnt          = ProtoField.uint8("wihart.advertise.linkcnt", "number of links", base.DEC)
f.adv_linkjoinslot     = ProtoField.uint16("wihart.advertise.linkslot", "link join slot", base.DEC)
f.adv_linkjoinbits     = ProtoField.uint8("wihart.advertise.linkbits", "link join bits(6:xmit,5-0:chanoffset)", base.HEX)

-- ack
local ackcodes = {
     [0] = "success",
    [61] = "no buffers available",
    [62] = "no alarm/event buffers available",
    [63] = "priority too low",
}

f.ack_code             = ProtoField.uint8("wihart.ack.code", "response code", base.DEC, ackcodes)
f.ack_timeadj          = ProtoField.int16("wihart.ack.timeadj", "time adjustment (usec)", base.DEC)

-- data => network layer PDU
f.nwk_control          = ProtoField.uint8("wihart.nwk.control", "control field", base.HEX)
f.nwk_control_dst64    = ProtoField.uint8("wihart.nwk.control.dst64", "dst64", base.DEC, eui64, 0x80)
f.nwk_control_src64    = ProtoField.uint8("wihart.nwk.control.src64", "src64", base.DEC, eui64, 0x40)
f.nwk_ttl              = ProtoField.uint8("wihart.nwk.ttl", "time to live hop count", base.DEC)
f.nwk_asn              = ProtoField.uint16("wihart.nwk.asn", "snippet of abs slot number", base.HEX)
f.nwk_graphid          = ProtoField.uint16("wihart.nwk.graphid", "graph id", base.HEX)
f.nwk_dstaddr          = ProtoField.uint16("wihart.nwk.dstaddr", "dstaddr", base.HEX, nickname)
f.nwk_dstaddr64        = ProtoField.uint64("wihart.nwk.dstaddr64", "dstaddr", base.HEX)
f.nwk_srcaddr          = ProtoField.uint16("wihart.nwk.srcaddr", "srcaddr", base.HEX, nickname)
f.nwk_srcaddr64        = ProtoField.uint64("wihart.nwk.srcaddr64", "srcaddr", base.HEX)

-- security sub-layer / decryption
f.sec_control          = ProtoField.uint8("wihart.nwk.sec", "security control", base.HEX)
f.sec_type             = ProtoField.uint8("wihart.nwk.sec.type", "security type", base.DEC, sectype, 0x0F)
f.sec_counter          = ProtoField.bytes("wihart.nwk.sec.counter", "nonce counter")
f.sec_mic              = ProtoField.bytes("wihart.nwk.sec.mic", "NPDU MIC")
f.enc_payload          = ProtoField.bytes("wihart.nwk.enc", "enciphered payload")
f.dec_payload          = ProtoField.bytes("wihart.nwk.decrypted", "decrypted payload")
f.dec_status           = ProtoField.string("wihart.nwk.decrypt_status", "decryption")
f.cmd_id               = ProtoField.uint16("wihart.cmd", "HART command", base.DEC)

-- Transport layer + aggregated-command fields (v1.1 command dissection).
f.tp_byte   = ProtoField.uint8("wihart.tp", "transport byte", base.HEX)
f.tp_ack    = ProtoField.uint8("wihart.tp.ack", "acknowledged", base.DEC, { [0] = "no", [1] = "yes" }, 0x80)
f.tp_resp   = ProtoField.uint8("wihart.tp.response", "response", base.DEC, { [0] = "request", [1] = "response" }, 0x40)
f.tp_bcast  = ProtoField.uint8("wihart.tp.broadcast", "broadcast", base.DEC, { [0] = "no", [1] = "yes" }, 0x20)
f.tp_seq    = ProtoField.uint8("wihart.tp.seq", "sequence number", base.DEC, nil, 0x1F)
f.dev_status = ProtoField.uint8("wihart.devstatus", "device status", base.HEX)
f.ext_status = ProtoField.uint8("wihart.extstatus", "extended device status", base.HEX)
f.cmd_len   = ProtoField.uint8("wihart.cmd.len", "data length", base.DEC)
f.cmd_rc    = ProtoField.uint8("wihart.cmd.rc", "response code", base.DEC)
f.cmd_data  = ProtoField.bytes("wihart.cmd.data", "command data")
-- 769 Read Join Status
f.c769_mode = ProtoField.uint8("wihart.c769.mode", "wireless mode (Common Table 51)", base.DEC, nil, 0x0F)
f.c769_js   = ProtoField.uint16("wihart.c769.joinstatus", "join status (Common Table 52)", base.HEX)
f.c769_nbr  = ProtoField.uint8("wihart.c769.neighbors", "available neighbors", base.DEC)
f.c769_adv  = ProtoField.uint8("wihart.c769.advpkts", "advertising packets received", base.DEC)
f.c769_att  = ProtoField.uint8("wihart.c769.attempts", "join attempts", base.DEC)
f.c769_rt   = ProtoField.uint32("wihart.c769.retrytimer", "join retry timer (1/32 ms)", base.DEC)
f.c769_st   = ProtoField.uint32("wihart.c769.searchtimer", "network search timer (1/32 ms)", base.DEC)
-- 780 Report Neighbor Health List
f.c780_idx  = ProtoField.uint8("wihart.c780.index", "neighbor table index", base.DEC)
f.c780_cnt  = ProtoField.uint8("wihart.c780.entries", "neighbor entries", base.DEC)
f.c780_total = ProtoField.uint8("wihart.c780.total", "total neighbors", base.DEC)
f.c780_nick = ProtoField.uint16("wihart.c780.nick", "neighbor nickname", base.HEX, nickname)
f.c780_flags = ProtoField.uint8("wihart.c780.flags", "neighbor flags (Common Table 59)", base.HEX)
f.c780_rsl  = ProtoField.int8("wihart.c780.rsl", "mean RSL (dBm)", base.DEC)
f.c780_txto = ProtoField.uint16("wihart.c780.txto", "packets transmitted to", base.DEC)
f.c780_fail = ProtoField.uint16("wihart.c780.failed", "failed transmits (no ACK)", base.DEC)
f.c780_rxfr = ProtoField.uint16("wihart.c780.rxfrom", "packets received from", base.DEC)
-- 787 Report Neighbor Signal Levels
f.c787_idx  = ProtoField.uint8("wihart.c787.index", "neighbor table index", base.DEC)
f.c787_cnt  = ProtoField.uint8("wihart.c787.entries", "neighbor entries", base.DEC)
f.c787_total = ProtoField.uint8("wihart.c787.total", "total neighbors", base.DEC)
f.c787_nick = ProtoField.uint16("wihart.c787.nick", "neighbor nickname", base.HEX, nickname)
f.c787_rsl  = ProtoField.int8("wihart.c787.rsl", "neighbor RSL (dBm)", base.DEC)
-- 779 Report Device Health (response only; periodically published to the NM)
f.c779_gen    = ProtoField.uint16("wihart.c779.pkts_generated", "packets generated", base.DEC)
f.c779_term   = ProtoField.uint16("wihart.c779.pkts_terminated", "packets terminated", base.DEC)
f.c779_dllmic = ProtoField.uint8("wihart.c779.dll_mic_fail", "data-link MIC failures", base.DEC)
f.c779_nwkmic = ProtoField.uint8("wihart.c779.nwk_mic_fail", "network (session) MIC failures", base.DEC)
f.c779_power  = ProtoField.uint8("wihart.c779.power", "power status (Common Table 58)", base.DEC)
f.c779_crc    = ProtoField.uint8("wihart.c779.crc_err", "CRC errors", base.DEC)
f.c779_nonce  = ProtoField.uint8("wihart.c779.nonce_miss", "unicast nonce counter values not received", base.DEC)
f.c779_qmax   = ProtoField.uint8("wihart.c779.queue_max", "max packet buffer queue length", base.DEC)
f.c779_qavg   = ProtoField.float("wihart.c779.queue_avg", "average packet buffer queue length")
f.c779_lat    = ProtoField.uint32("wihart.c779.latency_avg", "average latency from NM/GW (1/32 ms)", base.DEC)
f.c779_latvar = ProtoField.uint32("wihart.c779.latency_var", "latency variance (1/32 ms)", base.DEC)
f.c779_timely = ProtoField.uint32("wihart.c779.timely", "timely packets received", base.DEC)
f.c779_late   = ProtoField.uint32("wihart.c779.late", "late or lost packets", base.DEC)
f.c779_unksess = ProtoField.uint8("wihart.c779.unknown_session", "packets with unknown session", base.DEC)
-- 961 Write Network (Data-Link) Key
f.c961_key  = ProtoField.bytes("wihart.c961.key", "network (data-link) key")
f.c961_exec = ProtoField.bytes("wihart.c961.exec", "execution time (ASN)")
-- 962 Write Device Nickname
f.c962_nick = ProtoField.uint16("wihart.c962.nick", "nickname", base.HEX)
-- 963 Write/Modify Session
f.c963_type = ProtoField.uint8("wihart.c963.type", "session type (Common Table 48)", base.DEC)
f.c963_nick = ProtoField.uint16("wihart.c963.nick", "peer nickname", base.HEX, nickname)
f.c963_uid  = ProtoField.bytes("wihart.c963.uid", "peer unique ID")
f.c963_ctr  = ProtoField.uint32("wihart.c963.counter", "peer nonce counter")
f.c963_key  = ProtoField.bytes("wihart.c963.key", "session key")
f.c963_last = ProtoField.uint8("wihart.c963.last", "reserved / sessions remaining", base.DEC)
f.c963_exec = ProtoField.bytes("wihart.c963.exec", "execution time (ASN)")
-- 965 Write/Modify Superframe
f.c965_sfid = ProtoField.uint8("wihart.c965.sfid", "superframe ID", base.DEC)
f.c965_slots = ProtoField.uint16("wihart.c965.slots", "number of slots", base.DEC)
f.c965_flags = ProtoField.uint8("wihart.c965.flags", "superframe mode flags (Common Table 47)", base.HEX)
f.c965_last = ProtoField.uint8("wihart.c965.last", "reserved / superframes remaining", base.DEC)
f.c965_exec = ProtoField.bytes("wihart.c965.exec", "execution time (ASN)")
-- 967 Add Link / 968 Delete Link
f.cL_sfid   = ProtoField.uint8("wihart.link.sfid", "superframe ID", base.DEC)
f.cL_slot   = ProtoField.uint16("wihart.link.slot", "slot number", base.DEC)
f.cL_choff  = ProtoField.uint8("wihart.link.choffset", "channel offset", base.DEC)
f.cL_nick   = ProtoField.uint16("wihart.link.nick", "neighbor nickname", base.HEX, nickname)
f.cL_opts   = ProtoField.uint8("wihart.link.options", "link options (Common Table 46)", base.HEX)
f.cL_type   = ProtoField.uint8("wihart.link.type", "link type (Common Table 45)", base.DEC)
f.cL_rem    = ProtoField.uint16("wihart.link.remaining", "link entries remaining", base.DEC)
-- 0 Read Unique Identifier (HCF_SPEC-127)
f.c0_exp     = ProtoField.uint8("wihart.c0.expansion", "expansion (254)", base.DEC)
f.c0_devtype = ProtoField.uint16("wihart.c0.devtype", "expanded device type (Common Table 1)", base.HEX)
f.c0_minpreq = ProtoField.uint8("wihart.c0.minpre_req", "min request preambles", base.DEC)
f.c0_hartrev = ProtoField.uint8("wihart.c0.hartrev", "HART major revision", base.DEC)
f.c0_devrev  = ProtoField.uint8("wihart.c0.devrev", "device revision", base.DEC)
f.c0_swrev   = ProtoField.uint8("wihart.c0.swrev", "software revision", base.DEC)
f.c0_hwrev   = ProtoField.uint8("wihart.c0.hwrev", "hardware revision", base.DEC, nil, 0xF8)
f.c0_sig     = ProtoField.uint8("wihart.c0.signaling", "physical signaling code (Common Table 10)", base.DEC, nil, 0x07)
f.c0_flags   = ProtoField.uint8("wihart.c0.flags", "flags (Common Table 11)", base.HEX)
f.c0_devid   = ProtoField.uint24("wihart.c0.deviceid", "device ID", base.HEX)
f.c0_minpresp = ProtoField.uint8("wihart.c0.minpre_resp", "min response preambles", base.DEC)
f.c0_lastdv  = ProtoField.uint8("wihart.c0.lastdv", "last device variable code", base.DEC)
f.c0_ccc     = ProtoField.uint16("wihart.c0.ccc", "configuration change counter", base.DEC)
f.c0_extstat = ProtoField.uint8("wihart.c0.extstatus", "extended field device status (Common Table 17)", base.HEX)
f.c0_mfr     = ProtoField.uint16("wihart.c0.mfr", "manufacturer ID (Common Table 8)", base.HEX)
f.c0_pld     = ProtoField.uint16("wihart.c0.distributor", "private label distributor (Common Table 8)", base.HEX)
f.c0_profile = ProtoField.uint8("wihart.c0.profile", "device profile (Common Table 57)", base.DEC)
f.c0_model   = ProtoField.string("wihart.c0.model", "device model (from catalog)")
-- 1 Read PV / 3 Read Dynamic Variables
f.cv_units = ProtoField.uint8("wihart.var.units", "units code (Common Tables)", base.DEC)
f.cv_pv    = ProtoField.float("wihart.var.pv", "primary variable")
f.c3_loop  = ProtoField.float("wihart.c3.loop", "loop current (mA)")
f.cv_sv    = ProtoField.float("wihart.var.sv", "secondary variable")
f.cv_tv    = ProtoField.float("wihart.var.tv", "tertiary variable")
f.cv_qv    = ProtoField.float("wihart.var.qv", "quaternary variable")
-- 9 Read Device Variables with Status
f.c9_ext    = ProtoField.uint8("wihart.c9.extstatus", "extended device status", base.HEX)
f.c9_code   = ProtoField.uint8("wihart.c9.code", "device variable code", base.DEC)
f.c9_class  = ProtoField.uint8("wihart.c9.classification", "classification (Common Table 21)", base.DEC)
f.c9_units  = ProtoField.uint8("wihart.c9.units", "units code (Common Tables)", base.DEC)
f.c9_value  = ProtoField.float("wihart.c9.value", "device variable value")
f.c9_status = ProtoField.uint8("wihart.c9.status", "device variable status", base.HEX)
f.c9_ts     = ProtoField.uint32("wihart.c9.timestamp", "slot time (1/32 ms)", base.DEC)
-- 20 Read Long Tag
f.c20_tag = ProtoField.string("wihart.c20.longtag", "long tag")
-- 48 Read Additional Device Status
f.c48_devspec = ProtoField.bytes("wihart.c48.devspecific", "device-specific status (0-5)")
f.c48_ext    = ProtoField.uint8("wihart.c48.extstatus", "extended field device status (Common Table 17)", base.HEX)
f.c48_opmode = ProtoField.uint8("wihart.c48.opmode", "device operating mode (Common Table 14)", base.DEC)
f.c48_std0   = ProtoField.uint8("wihart.c48.std0", "standardized status 0 (Common Table 29)", base.HEX)
f.c48_std1   = ProtoField.uint8("wihart.c48.std1", "standardized status 1 (Common Table 30)", base.HEX)
f.c48_sat    = ProtoField.uint8("wihart.c48.analogsat", "analog channel saturated (Common Table 27)", base.HEX)
f.c48_std2   = ProtoField.uint8("wihart.c48.std2", "standardized status 2 (Common Table 31)", base.HEX)
f.c48_std3   = ProtoField.uint8("wihart.c48.std3", "standardized status 3 (Common Table 32)", base.HEX)
f.c48_fixed  = ProtoField.uint8("wihart.c48.analogfixed", "analog channel fixed (Common Table 28)", base.HEX)
f.c48_devspec2 = ProtoField.bytes("wihart.c48.devspecific2", "device-specific status (14+)")

-- ===========================================================================
-- advertise length / heuristic helpers (unchanged)
-- ===========================================================================

local function advertise_len(tvb, off, avail, mapsz)
    local p = off
    local function fits(n) return p + n <= off + avail end
    if not fits(7) then return nil end
    p = p + 7 -- absolute slot number (5) + join control (1) + active channels (1)
    if not fits(mapsz + 3) then return nil end
    p = p + mapsz + 2 -- channel map + graph id
    local nframes = tvb(p, 1):uint()
    p = p + 1
    for _ = 1, nframes do
        if not fits(4) then return nil end
        local nlinks = tvb(p + 3, 1):uint()
        p = p + 4 -- superframe id (1) + slots (2) + link count (1)
        if not fits(nlinks * 3) then return nil end
        p = p + nlinks * 3
    end
    return p - off
end

local function advertise_mapsz(tvb, off, avail)
    if avail < 7 then return nil end
    local count = tvb(off + 6, 1):uint()
    for _, mapsz in ipairs({ 2, math.ceil(count / 8) }) do
        if advertise_len(tvb, off, avail, mapsz) == avail then return mapsz end
    end
    return nil
end

local function looks_like_wihart(tvb)
    local len = tvb:len()
    if len < 1 + MIC_LEN then return false end
    local spec = tvb(0, 1):uint()
    if bits(spec, 6, 2) ~= 0 then return false end -- reserved bits
    local name = pkttype[bits(spec, 0, 3)]
    local body = len - 1 - MIC_LEN
    if name == "ack" then return body == 3 end
    if name == "keep alive" or name == "disconnect" then return body == 0 end
    if name == "advertise" then return advertise_mapsz(tvb, 1, body) ~= nil end
    if name == "data" then
        if body < NPDU_MIN then return false end
        local control = tvb(1, 1):uint()
        local need = NPDU_MIN + 6 * bits(control, 7, 1) + 6 * bits(control, 6, 1)
        return body >= need
    end
    return false
end

-- ===========================================================================
-- NPDU decryption glue
-- ===========================================================================

-- Returns offsets within the NPDU byte string `n` (1-based):
--   control, hdr_len (bytes before security control), dst (string), src (string)
local function npdu_layout(n)
    local control = n:byte(1)
    -- control(1)+ttl(1)+asn(2)+graph(2) = 6 bytes, so the first address is byte 7
    local p = 7
    local dlen = (bits(control, 7, 1) == 1) and 8 or 2
    local dst = n:sub(p, p + dlen - 1); p = p + dlen
    local slen = (bits(control, 6, 1) == 1) and 8 or 2
    local src = n:sub(p, p + slen - 1); p = p + slen
    if bits(control, 2, 1) == 1 then p = p + 2 end   -- proxy route
    if bits(control, 0, 1) == 1 then p = p + 8 end   -- source route 1
    if bits(control, 1, 1) == 1 then p = p + 8 end   -- source route 2
    return control, p, dst, src           -- p = 1-based offset of security control byte
end

local function zero_pad_addr(addr)        -- 2-byte nickname -> 8-byte, or EUI as-is
    if #addr == 8 then return addr end
    return string.char(0,0,0,0,0,0) .. addr
end

-- Harvest session keys (command 963) from a decrypted NPDU payload. The frame
-- is already MIC-verified, so scanning for the 2-byte command id 0x03C3 is safe
-- (a false match yields a key that simply never verifies anything).
local function harvest_keys(netid, pt)
    local i = 1
    while i <= #pt - 2 do
        if pt:byte(i) == 0x03 and pt:byte(i + 1) == 0xC3 then
            local bc = pt:byte(i + 2)
            -- 963 data (starts at pt[i+3]): [type(1)][nickname(2)][uid(5)]
            -- [peer nonce counter(4)][key(16)] = 28 bytes
            if bc and bc >= 28 and i + 2 + 28 <= #pt then
                local nick    = pt:sub(i + 4, i + 5)      -- peer nickname
                local counter = pt:sub(i + 11, i + 14)    -- peer nonce counter (BE)
                local key     = pt:sub(i + 15, i + 30)    -- session key
                if #key == 16 then add_session_key(netid, key) end
                -- Seed the peer's starting counter so frames FROM this peer
                -- decrypt even when the capture starts mid-session (the device's
                -- own counter resets to 0, so its direction needs no seed).
                if #nick == 2 and #counter == 4 then
                    local memk = netid .. "/" .. string.format("%02x%02x", nick:byte(1), nick:byte(2))
                    if ctr_hi[memk] == nil then
                        ctr_hi[memk] = counter:byte(1) * 16777216 + counter:byte(2) * 65536
                            + counter:byte(3) * 256 + counter:byte(4)
                    end
                end
            end
        end
        i = i + 1
    end
end

-- Try to decrypt one NPDU. Returns plaintext, status-string, key-used-hex.
local function try_decrypt(netid, n)
    if not CRYPTO_OK then return nil, "unavailable (AES self-test failed)" end
    if not netid then return nil, "no network id" end
    local control, soff, dst, src = npdu_layout(n)
    if soff > #n then return nil, "short" end
    local sctl = n:byte(soff)
    local stype = sctl % 16
    local ttl_zero = n:sub(1,1) .. "\0" .. n:sub(3)   -- zero the TTL (byte 2) for AAD

    if stype == 1 then
        -- join frame: 4-byte counter, MIC(4), ciphertext
        local counter = n:sub(soff + 1, soff + 4)
        local mic     = n:sub(soff + 5, soff + 8)
        local ct      = n:sub(soff + 9)
        local key = join_keys[netid]
        if not key then return nil, "join key not set for netid " .. netid end
        -- AAD = header (control..MIC) with TTL, counter, MIC zeroed
        local aad = ttl_zero:sub(1, soff) .. "\0\0\0\0" .. "\0\0\0\0"
        local n0, addr
        if bits(control, 6, 1) == 1 then        -- src is EUI-64 -> join request
            n0, addr = "\0", src
        else                                    -- dst is EUI-64 -> join response
            n0, addr = "\1", dst
        end
        local nonce = n0 .. counter .. addr
        local pt = ccm_star_decrypt(key, nonce, aad, ct, mic)
        if pt then
            harvest_keys(netid, pt)
            return pt, "ok (join key)"
        end
        return nil, "join key did not verify"
    elseif stype == 0 then
        -- operational frame: 1-byte counter, MIC(4), ciphertext
        local low   = n:byte(soff + 1)
        local mic   = n:sub(soff + 2, soff + 5)
        local ct    = n:sub(soff + 6)
        local aad   = ttl_zero:sub(1, soff) .. "\0" .. "\0\0\0\0"
        local addr  = zero_pad_addr(src)
        local keys  = session_keys[netid]
        if not keys or #keys == 0 then return nil, "no session key (need the join handshake)" end
        local srchex = src:gsub(".", function(c) return string.format("%02x", c:byte()) end)
        local memkey = netid .. "/" .. srchex
        local base = ctr_hi[memkey] or 0
        -- candidate full counters: around the last good value, then from 0
        local cand = {}
        local hibase = base - (base % 256)
        for _, h in ipairs({ hibase, hibase + 256, hibase - 256, hibase + 512, 0, 256, 512 }) do
            if h >= 0 then cand[#cand + 1] = h + low end
        end
        -- try the key that last worked for this source first, then the rest
        local order = {}
        if pref_key[memkey] then order[1] = pref_key[memkey] end
        for _, key in ipairs(keys) do
            if key ~= pref_key[memkey] then order[#order + 1] = key end
        end
        for _, key in ipairs(order) do
            for _, full in ipairs(cand) do
                local nonce = "\0" .. string.char(
                    math.floor(full / 16777216) % 256,
                    math.floor(full / 65536) % 256,
                    math.floor(full / 256) % 256,
                    full % 256) .. addr
                local pt = ccm_star_decrypt(key, nonce, aad, ct, mic)
                if pt then
                    ctr_hi[memkey] = full
                    pref_key[memkey] = key
                    harvest_keys(netid, pt)
                    return pt, "ok (session key)"
                end
            end
        end
        return nil, "no session key verified"
    end
    return nil, "security type " .. stype .. " not handled"
end

-- ===========================================================================
-- Decrypted payload: Transport Layer + aggregated HART commands (HCF_SPEC-085
-- section 9.2, HCF_SPEC-155 command field layouts).
-- ===========================================================================

local cmd_names = {
    [0] = "Read Unique Identifier", [1] = "Read Primary Variable",
    [3] = "Read Dynamic Variables", [9] = "Read Device Variables with Status",
    [15] = "Read Device Information",
    [20] = "Read Long Tag", [48] = "Read Additional Device Status",
    [768] = "Write Join Key", [769] = "Read Join Status",
    [777] = "Read Wireless Device Capabilities", [779] = "Report Device Health",
    [780] = "Report Neighbor Health List", [781] = "Read Device Nickname Address",
    [787] = "Report Neighbor Signal Levels", [793] = "Write RTC Time Mapping",
    [795] = "Write Timer Interval",
    [796] = "Read Timer Interval", [799] = "Request Timetable", [800] = "Read Timetable",
    [801] = "Delete Timetable", [805] = "Write CCA Mode",
    [808] = "Read Packet Time-to-Live",
    [809] = "Write Packet Time-to-Live", [810] = "Read Join Priority",
    [811] = "Write Join Priority", [814] = "Read Device List Entries",
    [815] = "Add Device List Table Entry", [816] = "Delete Device List Table Entry",
    [821] = "Write Network Access Mode", [822] = "Read Network Access Mode",
    [823] = "Request Session", [833] = "Read Device's Neighbor Health",
    [847] = "Transfer Network List to White List", [848] = "Generate Key",
    [849] = "Read Device's Join Key", [850] = "Write Device's Join Key",
    [851] = "Change Key Now", [855] = "Read Session (Extended)",
    [860] = "Read Join Key Mode", [861] = "Write Join Key Mode",
    [862] = "Read Timetable by ID", [961] = "Write Network (Data-Link) Key",
    [962] = "Write Device Nickname Address", [963] = "Write/Modify Session",
    [964] = "Delete Session", [965] = "Write/Modify Superframe",
    [966] = "Delete Superframe", [967] = "Add Link", [968] = "Delete Link",
    [971] = "Write Neighbor Property Flag", [973] = "Write/Modify Timetable",
    [974] = "Write/Modify Route", [979] = "Write Security Level Supported",
}

-- Per-command field decoders. Each gets (tree, tv, off, en, is_resp): tv is the
-- decrypted-payload Tvb, [off,en) is this command's data region (after the
-- response code for responses). All decode only fields that fit (commands may be
-- truncated), so a short/partial command never overruns.
local function dec_769(t, tv, off, en, is_resp)  -- response only
    if not is_resp or off >= en then return end
    t:add(f.c769_mode, tv(off, 1))
    if off + 3 <= en then t:add(f.c769_js, tv(off + 1, 2)) end
    if off + 4 <= en then t:add(f.c769_nbr, tv(off + 3, 1)) end
    if off + 5 <= en then t:add(f.c769_adv, tv(off + 4, 1)) end
    if off + 6 <= en then t:add(f.c769_att, tv(off + 5, 1)) end
    if off + 10 <= en then t:add(f.c769_rt, tv(off + 6, 4)) end
    if off + 14 <= en then t:add(f.c769_st, tv(off + 10, 4)) end
end
local function dec_780(t, tv, off, en, is_resp)
    if not is_resp then
        if off + 1 <= en then t:add(f.c780_idx, tv(off, 1)) end
        if off + 2 <= en then t:add(f.c780_cnt, tv(off + 1, 1)) end
        return
    end
    if off + 1 > en then return end
    t:add(f.c780_idx, tv(off, 1))
    local n = 0
    if off + 2 <= en then t:add(f.c780_cnt, tv(off + 1, 1)); n = tv(off + 1, 1):uint() end
    if off + 3 <= en then t:add(f.c780_total, tv(off + 2, 1)) end
    local p = off + 3
    for i = 1, n do
        if p + 10 > en then break end
        local e = t:add(tv(p, 10), string.format("Neighbor %d", i))
        e:add(f.c780_nick, tv(p, 2))
        e:add(f.c780_flags, tv(p + 2, 1))
        e:add(f.c780_rsl, tv(p + 3, 1))
        e:add(f.c780_txto, tv(p + 4, 2))
        e:add(f.c780_fail, tv(p + 6, 2))
        e:add(f.c780_rxfr, tv(p + 8, 2))
        p = p + 10
    end
end
local function dec_787(t, tv, off, en, is_resp)  -- Report Neighbor Signal Levels
    if not is_resp then
        if off + 1 <= en then t:add(f.c787_cnt, tv(off, 1)) end  -- request: entries to read
        return
    end
    if off + 1 > en then return end
    t:add(f.c787_idx, tv(off, 1))
    local n = 0
    if off + 2 <= en then t:add(f.c787_cnt, tv(off + 1, 1)); n = tv(off + 1, 1):uint() end
    if off + 3 <= en then t:add(f.c787_total, tv(off + 2, 1)) end
    local p = off + 3
    for i = 1, n do
        if p + 3 > en then break end
        local e = t:add(tv(p, 3), string.format("Neighbor %d", i))
        e:add(f.c787_nick, tv(p, 2))
        e:add(f.c787_rsl, tv(p + 2, 1))
        p = p + 3
    end
end
local function dec_961(t, tv, off, en)
    if off + 16 <= en then t:add(f.c961_key, tv(off, 16)) end
    if off + 21 <= en then t:add(f.c961_exec, tv(off + 16, 5)) end
end
local function dec_962(t, tv, off, en)
    if off + 2 <= en then t:add(f.c962_nick, tv(off, 2)) end
end
local function dec_963(t, tv, off, en, is_resp)
    local p = off
    if p + 1 > en then return end; t:add(f.c963_type, tv(p, 1)); p = p + 1
    if p + 2 <= en then t:add(f.c963_nick, tv(p, 2)); p = p + 2 else return end
    if p + 5 <= en then t:add(f.c963_uid, tv(p, 5)); p = p + 5 else return end
    if p + 4 <= en then t:add(f.c963_ctr, tv(p, 4)); p = p + 4 else return end
    if p + 16 <= en then t:add(f.c963_key, tv(p, 16)); p = p + 16 else return end
    if p + 1 <= en then
        t:add(f.c963_last, tv(p, 1)):append_text(is_resp and " (sessions remaining)" or " (reserved)")
        p = p + 1
    end
    if p + 5 <= en then t:add(f.c963_exec, tv(p, 5)) end
end
local function dec_965(t, tv, off, en, is_resp)
    local p = off
    if p + 1 > en then return end; t:add(f.c965_sfid, tv(p, 1)); p = p + 1
    if p + 2 <= en then t:add(f.c965_slots, tv(p, 2)); p = p + 2 else return end
    if p + 1 <= en then t:add(f.c965_flags, tv(p, 1)); p = p + 1 else return end
    if p + 1 <= en then
        t:add(f.c965_last, tv(p, 1)):append_text(is_resp and " (superframes remaining)" or " (reserved)")
        p = p + 1
    end
    if p + 5 <= en then t:add(f.c965_exec, tv(p, 5)) end
end
local function dec_967(t, tv, off, en, is_resp)
    local p = off
    if p + 1 > en then return end; t:add(f.cL_sfid, tv(p, 1)); p = p + 1
    if p + 2 <= en then t:add(f.cL_slot, tv(p, 2)); p = p + 2 else return end
    if p + 1 <= en then t:add(f.cL_choff, tv(p, 1)); p = p + 1 else return end
    if p + 2 <= en then t:add(f.cL_nick, tv(p, 2)); p = p + 2 else return end
    if p + 1 <= en then t:add(f.cL_opts, tv(p, 1)); p = p + 1 else return end
    if p + 1 <= en then t:add(f.cL_type, tv(p, 1)); p = p + 1 else return end
    if is_resp and p + 2 <= en then t:add(f.cL_rem, tv(p, 2)) end
end
local function dec_968(t, tv, off, en, is_resp)
    local p = off
    if p + 1 > en then return end; t:add(f.cL_sfid, tv(p, 1)); p = p + 1
    if p + 2 <= en then t:add(f.cL_slot, tv(p, 2)); p = p + 2 else return end
    if p + 2 <= en then t:add(f.cL_nick, tv(p, 2)); p = p + 2 else return end
    if is_resp and p + 2 <= en then t:add(f.cL_rem, tv(p, 2)) end
end
-- Universal (HCF_SPEC-127) / Common-Practice decoders. These are READ commands,
-- so only the RESPONSE carries fields; add_at appends a field at the cursor if
-- it fits (commands truncate at the end) and returns the new cursor, or nil.
local function add_at(t, tv, p, en, field, sz)
    if not p or p + sz > en then return nil end
    t:add(field, tv(p, sz)); return p + sz
end
local function dec_0(t, tv, off, en, is_resp)   -- Read Unique Identifier
    if not is_resp then return end
    local p = off
    p = add_at(t, tv, p, en, f.c0_exp, 1)
    local devtype; if p and p + 2 <= en then devtype = tv(p, 2):uint() end
    p = add_at(t, tv, p, en, f.c0_devtype, 2)
    p = add_at(t, tv, p, en, f.c0_minpreq, 1); p = add_at(t, tv, p, en, f.c0_hartrev, 1)
    p = add_at(t, tv, p, en, f.c0_devrev, 1); p = add_at(t, tv, p, en, f.c0_swrev, 1)
    if p and p + 1 <= en then t:add(f.c0_hwrev, tv(p, 1)); t:add(f.c0_sig, tv(p, 1)); p = p + 1 else p = nil end
    p = add_at(t, tv, p, en, f.c0_flags, 1); p = add_at(t, tv, p, en, f.c0_devid, 3)
    p = add_at(t, tv, p, en, f.c0_minpresp, 1); p = add_at(t, tv, p, en, f.c0_lastdv, 1)
    p = add_at(t, tv, p, en, f.c0_ccc, 2); p = add_at(t, tv, p, en, f.c0_extstat, 1)
    local mfr; if p and p + 2 <= en then mfr = tv(p, 2):uint() end
    p = add_at(t, tv, p, en, f.c0_mfr, 2); p = add_at(t, tv, p, en, f.c0_pld, 2)
    add_at(t, tv, p, en, f.c0_profile, 1)
    if devtype and mfr then
        local e = dev_catalog[string.format("%04x/%04x", mfr, devtype)]
        if e then
            local label = (e.mfr ~= "" and (e.mfr .. " ") or "") .. e.model
            t:add(f.c0_model, tv(off, 0), label):set_generated()
        end
    end
end
local function dec_1(t, tv, off, en, is_resp)   -- Read Primary Variable
    if not is_resp then return end
    local p = add_at(t, tv, off, en, f.cv_units, 1)
    add_at(t, tv, p, en, f.cv_pv, 4)
end
local function dec_3(t, tv, off, en, is_resp)   -- Read Dynamic Variables + Loop Current
    if not is_resp then return end
    local p = add_at(t, tv, off, en, f.c3_loop, 4)
    p = add_at(t, tv, p, en, f.cv_units, 1); p = add_at(t, tv, p, en, f.cv_pv, 4)
    p = add_at(t, tv, p, en, f.cv_units, 1); p = add_at(t, tv, p, en, f.cv_sv, 4)
    p = add_at(t, tv, p, en, f.cv_units, 1); p = add_at(t, tv, p, en, f.cv_tv, 4)
    p = add_at(t, tv, p, en, f.cv_units, 1); add_at(t, tv, p, en, f.cv_qv, 4)
end
local function dec_9(t, tv, off, en, is_resp)   -- Read Device Variables with Status
    if not is_resp then return end
    local p = add_at(t, tv, off, en, f.c9_ext, 1)
    if not p then return end
    local nslots = math.floor((en - p) / 8)     -- trailing 4-byte timestamp (if any) is < 8
    for i = 0, nslots - 1 do
        if p + 8 > en then break end
        local e = t:add(tv(p, 8), string.format("Slot %d", i))
        e:add(f.c9_code, tv(p, 1)); e:add(f.c9_class, tv(p + 1, 1)); e:add(f.c9_units, tv(p + 2, 1))
        e:add(f.c9_value, tv(p + 3, 4)); e:add(f.c9_status, tv(p + 7, 1))
        p = p + 8
    end
    if p + 4 <= en then t:add(f.c9_ts, tv(p, 4)) end
end
local function dec_20(t, tv, off, en)           -- Read Long Tag (32 Latin-1 bytes)
    if off >= en then return end
    local nb = en - off; if nb > 32 then nb = 32 end
    local s = tv(off, nb):raw():gsub("[\0 ]+$", "")         -- trim trailing NULs/spaces
    s = s:gsub("[\128-\255]", function(c)                   -- Latin-1 -> UTF-8 so high
        local b = c:byte()                                  -- characters render correctly
        return string.char(0xC0 + math.floor(b / 64), 0x80 + b % 64)
    end)
    t:add(f.c20_tag, tv(off, nb), s)
end
local function dec_48(t, tv, off, en, is_resp)  -- Read Additional Device Status
    if not is_resp then return end
    local p = off
    if p + 6 <= en then t:add(f.c48_devspec, tv(p, 6)); p = p + 6
    elseif p < en then t:add(f.c48_devspec, tv(p, en - p)); return end
    p = add_at(t, tv, p, en, f.c48_ext, 1); p = add_at(t, tv, p, en, f.c48_opmode, 1)
    p = add_at(t, tv, p, en, f.c48_std0, 1); p = add_at(t, tv, p, en, f.c48_std1, 1)
    p = add_at(t, tv, p, en, f.c48_sat, 1); p = add_at(t, tv, p, en, f.c48_std2, 1)
    p = add_at(t, tv, p, en, f.c48_std3, 1); p = add_at(t, tv, p, en, f.c48_fixed, 1)
    if p and p < en then t:add(f.c48_devspec2, tv(p, en - p)) end
end
local function dec_779(t, tv, off, en, is_resp)  -- Report Device Health (response only)
    if not is_resp then return end
    local p = off
    p = add_at(t, tv, p, en, f.c779_gen, 2)
    p = add_at(t, tv, p, en, f.c779_term, 2)
    p = add_at(t, tv, p, en, f.c779_dllmic, 1)
    p = add_at(t, tv, p, en, f.c779_nwkmic, 1)
    p = add_at(t, tv, p, en, f.c779_power, 1)
    p = add_at(t, tv, p, en, f.c779_crc, 1)
    p = add_at(t, tv, p, en, f.c779_nonce, 1)
    p = add_at(t, tv, p, en, f.c779_qmax, 1)
    p = add_at(t, tv, p, en, f.c779_qavg, 4)
    p = add_at(t, tv, p, en, f.c779_lat, 4)
    p = add_at(t, tv, p, en, f.c779_latvar, 4)
    p = add_at(t, tv, p, en, f.c779_timely, 4)
    p = add_at(t, tv, p, en, f.c779_late, 4)
    add_at(t, tv, p, en, f.c779_unksess, 1)
end

local cmd_decoders = {
    [0] = dec_0, [1] = dec_1, [3] = dec_3, [9] = dec_9, [20] = dec_20, [48] = dec_48,
    [769] = dec_769, [779] = dec_779, [780] = dec_780, [787] = dec_787, [961] = dec_961, [962] = dec_962,
    [963] = dec_963, [965] = dec_965, [967] = dec_967, [968] = dec_968,
}

-- Walk a decrypted NPDU payload (Transport PDU): transport byte, device/extended
-- status, then the aggregated commands. tv is the decrypted-payload Tvb.
local function dissect_tpdu(dtree, tv)
    local n = tv:len()
    if n < 3 then return end
    local tp = tv(0, 1):uint()
    local tpt = dtree:add(f.tp_byte, tv(0, 1))
    tpt:add(f.tp_ack, tv(0, 1)); tpt:add(f.tp_resp, tv(0, 1))
    tpt:add(f.tp_bcast, tv(0, 1)); tpt:add(f.tp_seq, tv(0, 1))
    local is_resp = bits(tp, 6, 1) == 1
    dtree:add(f.dev_status, tv(1, 1))
    dtree:add(f.ext_status, tv(2, 1))
    local p = 3
    while p + 3 <= n do
        local cmd = tv(p, 2):uint()
        local len = tv(p + 2, 1):uint()
        if p + 3 + len > n then
            dtree:add(tv(p, n - p), "[truncated / trailing bytes]")
            break
        end
        local name = cmd_names[cmd]
        local ct = dtree:add(tv(p, 3 + len),
            string.format("Command %d%s", cmd, name and (" (" .. name .. ")") or ""))
        ct:add(f.cmd_id, tv(p, 2))
        ct:add(f.cmd_len, tv(p + 2, 1))
        local doff, dend = p + 3, p + 3 + len
        if is_resp and len >= 1 then
            ct:add(f.cmd_rc, tv(doff, 1)); doff = doff + 1
        end
        if dend > doff then ct:add(f.cmd_data, tv(doff, dend - doff)) end
        local dec = cmd_decoders[cmd]
        if dec then pcall(dec, ct, tv, doff, dend, is_resp) end
        p = dend
    end
end

-- ===========================================================================
-- Dissector
-- ===========================================================================

function wihart.dissector(tvb, pinfo, tree)
    local len = tvb:len()
    if len < 1 + MIC_LEN then return 0 end

    pinfo.cols.protocol = "WiHART"

    local spec = tvb(0, 1):uint()
    local pduname = pkttype[bits(spec, 0, 3)] or "unknown"
    pinfo.cols.info = pduname

    local subtree = tree:add(wihart, tvb(), "WirelessHART DLPDU")
    local pan = wpan_dst_pan()
    local netid = pan and pan.value or nil
    if pan then
        subtree:add(f.netid, tvb(0, 0), pan.value):set_generated()
    end
    local spectree = subtree:add(f.dlpduspec, tvb(0, 1))
    spectree:add(f.dlpduspec_priority, tvb(0, 1))
    spectree:add(f.dlpduspec_netkey, tvb(0, 1))
    spectree:add(f.dlpduspec_type, tvb(0, 1))

    local datalen = len - 1 - MIC_LEN
    if datalen > 0 then
        subtree:add(f.dlpdudata, tvb(1, datalen))
    end
    subtree:add(f.mic, tvb(len - MIC_LEN, MIC_LEN))

    local pos = 1
    local function add(t, field, size)
        local item = t:add(field, tvb(pos, size))
        pos = pos + size
        return item
    end

    if pduname == "ack" then
        local acktree = subtree:add(wihart, tvb(1, datalen), "WirelessHART ACK")
        add(acktree, f.ack_code, 1)
        add(acktree, f.ack_timeadj, 2)

    elseif pduname == "advertise" then
        local advtree = subtree:add(wihart, tvb(1, datalen), "WirelessHART ADVERTISE")
        add(advtree, f.adv_slot, 5)
        add(advtree, f.adv_joinctl, 1)
        local mapsz = advertise_mapsz(tvb, 1, datalen) or math.ceil(tvb(pos, 1):uint() / 8)
        add(advtree, f.adv_mapsz, 1)
        local mapitem = add(advtree, f.adv_map, mapsz)
        if mapsz > 0 then
            mapitem:append_text(" (channels " .. channel_list(tvb, pos - mapsz, mapsz) .. ")")
        end
        add(advtree, f.adv_graphid, 2)
        local framecnt = tvb(pos, 1):uint()
        add(advtree, f.adv_framecnt, 1)
        for _ = 1, framecnt do
            add(advtree, f.adv_frameid, 1)
            add(advtree, f.adv_framesz, 2)
            local linkcnt = tvb(pos, 1):uint()
            add(advtree, f.adv_linkcnt, 1)
            for _ = 1, linkcnt do
                add(advtree, f.adv_linkjoinslot, 2)
                add(advtree, f.adv_linkjoinbits, 1)
            end
        end

    elseif pduname == "data" then
        local nwktree = subtree:add(wihart, tvb(1, datalen), "WirelessHART NPDU")
        local control = tvb(pos, 1):uint()
        local ctltree = add(nwktree, f.nwk_control, 1)
        ctltree:add(f.nwk_control_dst64, tvb(pos - 1, 1))
        ctltree:add(f.nwk_control_src64, tvb(pos - 1, 1))
        add(nwktree, f.nwk_ttl, 1)
        add(nwktree, f.nwk_asn, 2)
        add(nwktree, f.nwk_graphid, 2)
        if bits(control, 7, 1) == 1 then
            add(nwktree, f.nwk_dstaddr64, 8)
        else
            add(nwktree, f.nwk_dstaddr, 2)
        end
        if bits(control, 6, 1) == 1 then
            add(nwktree, f.nwk_srcaddr64, 8)
        else
            add(nwktree, f.nwk_srcaddr, 2)
        end

        -- Security sub-layer + decryption. Work on the raw NPDU bytes.
        local npdu = tvb(1, datalen):raw()
        local okp, control2, soff, dst, src = pcall(npdu_layout, npdu)
        if okp and soff and soff <= #npdu then
            local sctl = npdu:byte(soff)
            local stype = sctl % 16
            local sectree = nwktree:add(f.sec_control, tvb(1 + soff - 1, 1))
            sectree:add(f.sec_type, tvb(1 + soff - 1, 1))
            -- npdu byte index k (1-based) maps to original tvb offset k, since
            -- the NPDU starts at tvb offset 1 (after the DLPDU specifier).
            local clen = (stype == 0) and 1 or 4
            local encoff = soff + clen + 5          -- 1-based index of first ciphertext byte
            if soff + clen + 4 <= #npdu then
                nwktree:add(f.sec_counter, tvb(soff + 1, clen))
                nwktree:add(f.sec_mic, tvb(soff + clen + 1, 4))
                if encoff <= #npdu then
                    nwktree:add(f.enc_payload, tvb(encoff, #npdu - encoff + 1))
                end
            end
            -- Decrypt (cache the result per frame so clicks/second pass are instant).
            local pt, status
            local cached = frame_dec[pinfo.number]
            if cached then
                pt, status = cached.pt, cached.status
            else
                local okd, a, b = pcall(try_decrypt, netid, npdu)
                if okd then pt, status = a, b else status = "error: " .. tostring(a) end
                -- Cache the outcome (success or failure). Session keys are always
                -- delivered before the traffic that uses them, so a forward pass
                -- never caches a false negative; prefs_changed clears this.
                frame_dec[pinfo.number] = { pt = pt, status = status }
            end
            nwktree:add(f.dec_status, status or "not attempted"):set_generated()
            if pt then
                -- present decrypted payload as a synthetic tvb (gsub returns the
                -- hex string plus a count; keep only the string for ByteArray.new)
                local hexstr = pt:gsub(".", function(c) return string.format("%02x", c:byte()) end)
                local dtvb = ByteArray.new(hexstr):tvb("Decrypted NPDU payload")
                local dtree = nwktree:add(f.dec_payload, dtvb()):set_generated()
                pinfo.cols.info:append(" [decrypted]")
                -- Walk the Transport PDU: transport byte, status, aggregated commands.
                local ok_tp, err_tp = pcall(dissect_tpdu, dtree, dtvb)
                if not ok_tp then
                    dtree:add(f.dec_status, "TPDU parse error: " .. tostring(err_tp)):set_generated()
                end
            end
        end
    end

    return len
end

-- Preferences (the "key-log").
wihart.prefs.join_keys = Pref.string("Join keys (netid=hex; ...)", "",
    "Per-network join key(s). Format: 4321=11111111000000000000000000000000; " ..
    "16 bytes (32 hex) each. Decrypts the join handshake and auto-recovers session keys.")
wihart.prefs.session_keys = Pref.string("Session keys (netid=hex; ...)", "",
    "Optional. Session key(s) for captures that do NOT contain the join handshake.")

function wihart.prefs_changed()
    seen_session = {}
    session_keys = {}
    ctr_hi = {}
    pref_key = {}
    frame_dec = {}
    reparse_prefs()
end
reparse_prefs()

-- Automatic detection on any 802.15.4 capture. Can be switched off under
-- Analyze > Enabled Protocols (wihart_wpan).
wihart:register_heuristic("wpan", function(tvb, pinfo, tree)
    if not looks_like_wihart(tvb) then return false end
    wihart.dissector(tvb, pinfo, tree)
    return true
end)

-- Manual fallback: Analyze > Decode As... > "IEEE 802.15.4 PANID" > WIHART.
DissectorTable.get("wpan.panid"):add_for_decode_as(wihart)
