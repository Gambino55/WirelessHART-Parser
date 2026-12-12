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
                -- best-effort: list recognizable HART command ids (03C1/03C2/03C3 etc.)
                local i = 1
                while i <= #pt - 2 do
                    local a, b = pt:byte(i), pt:byte(i + 1)
                    if a == 0x03 and (b >= 0xC0 and b <= 0xD5) then
                        dtree:add(f.cmd_id, dtvb(i - 1, 2), a * 256 + b):set_generated()
                        i = i + 2
                    else
                        i = i + 1
                    end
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
