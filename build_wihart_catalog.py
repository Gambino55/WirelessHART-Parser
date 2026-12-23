#!/usr/bin/env python3
"""
build_wihart_catalog.py  --  Generate the shared WirelessHART device catalog.

Walks an AMS / FieldComm HART device-descriptor (DD) library and emits a flat
TSV mapping each (manufacturer code, device-type code) to the manufacturer and
model name. The same file is read by the Wireshark dissector (wirelesshart.lua)
and can be bundled into MeshLens -- one source of truth for both.

The library is laid out as  <root>/<mfrHex>/<devTypeHex>/<files...>  where the
folder names are the hex codes, and each device-type folder contains a text
`.fhx` descriptor naming the manufacturer and model. We read the names from the
`.fhx` and the codes from the `.fhx` IDs (cross-checked against the folder
names).

Usage:
    python3 build_wihart_catalog.py <library_root> [-o wihart_devices.tsv]

Run it on the machine where the DD library actually lives (e.g. your Mac): a
local process hydrates Google-Drive-streamed files on open, which a remote
bridge cannot do.

Output columns (tab-separated, one header row):
    mfr        4-hex manufacturer code, lowercase   (matches Command 0)
    devtype    4-hex expanded device-type code, lowercase
    manufacturer   manufacturer name, e.g. "CSI."
    model          device-type / model name, e.g. "AMS Wireless Vibration Monitor"
"""
import os, re, sys, argparse

# Field patterns (the .fhx is plain text; values are quoted / decimal).
RE_MFR_NAME  = re.compile(r'DEVICE_MANUFACTURER\s+NAME\s*=\s*"([^"]*)"')
RE_MFR_ID    = re.compile(r'HART_MANUFACTURER_ID\s*=\s*(\d+)')
RE_DEV_NAME  = re.compile(r'HART_DEVICE_TYPE\s+NAME\s*=\s*"([^"]*)"')
RE_DEV_ID    = re.compile(r'DEVICE_TYPE_ID\s*=\s*(\d+)')


def decode(raw):
    """Decode .fhx bytes. Honors a BOM; also detects BOM-less UTF-16 (these
    files are usually UTF-16LE) so a missing BOM doesn't silently drop a device."""
    if raw[:2] == b"\xff\xfe":
        return raw.decode("utf-16-le", "replace")
    if raw[:2] == b"\xfe\xff":
        return raw.decode("utf-16-be", "replace")
    if raw[:3] == b"\xef\xbb\xbf":
        return raw.decode("utf-8-sig", "replace")
    head = raw[:400]
    if head.count(b"\x00") > len(head) // 4:   # BOM-less UTF-16
        enc = "utf-16-le" if raw[1:2] == b"\x00" else "utf-16-be"
        return raw.decode(enc, "replace")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1", "replace")


def safe_listdir(path):
    try:
        return os.listdir(path)
    except OSError:
        return []


def hex4(n):
    return format(n & 0xFFFF, "04x")


def parse_fhx(path):
    """Return (mfr_name, mfr_id, dev_name, dev_id) or None if not parseable."""
    try:
        text = decode(open(path, "rb").read())
    except OSError:
        return None
    mn = RE_MFR_NAME.search(text)
    mi = RE_MFR_ID.search(text)
    dn = RE_DEV_NAME.search(text)
    di = RE_DEV_ID.search(text)
    if not (mn and mi and dn and di):
        return None
    return (mn.group(1).strip(), int(mi.group(1)),
            dn.group(1).strip(), int(di.group(1)))


def main():
    ap = argparse.ArgumentParser(description="Build the WirelessHART device catalog TSV.")
    ap.add_argument("root", help="path to the HART DD library root (the folder of <mfrHex> dirs)")
    ap.add_argument("-o", "--out", default="wihart_devices.tsv", help="output TSV path")
    args = ap.parse_args()

    if not os.path.isdir(args.root):
        sys.exit("error: not a directory: " + args.root)

    # key (mfr_hex, devtype_hex) -> (manufacturer, model)
    catalog = {}
    folders_seen = 0
    no_fhx = 0
    unparsed = 0
    mismatches = 0

    # Pre-list the manufacturer folders so progress can show against a total.
    mfr_dirs = [d for d in sorted(safe_listdir(args.root))
                if os.path.isdir(os.path.join(args.root, d))
                and re.fullmatch(r"[0-9A-Fa-f]{1,6}", d)
                and int(d, 16) <= 0xFFFF]
    total_mfr = len(mfr_dirs)

    for idx, mfr_dir in enumerate(mfr_dirs, 1):
        mfr_path = os.path.join(args.root, mfr_dir)
        sys.stderr.write("\r  manufacturer %d/%d  entries so far: %d   "
                         % (idx, total_mfr, len(catalog)))
        sys.stderr.flush()
        for dev_dir in sorted(safe_listdir(mfr_path)):
            dev_path = os.path.join(mfr_path, dev_dir)
            if not os.path.isdir(dev_path):
                continue
            if not re.fullmatch(r"[0-9A-Fa-f]{1,4}", dev_dir):
                continue  # not a device-type-code folder (e.g. "Images01")
            folders_seen += 1

            fhx = sorted(f for f in safe_listdir(dev_path) if f.lower().endswith(".fhx"))
            if not fhx:
                no_fhx += 1
                continue
            parsed = None
            for f in fhx:
                parsed = parse_fhx(os.path.join(dev_path, f))
                if parsed:
                    break
            if not parsed:
                unparsed += 1
                continue

            mfr_name, mfr_id, dev_name, dev_id = parsed
            # Prefer the IDs stated inside the .fhx; cross-check the folder names.
            mfr_hex, dev_hex = hex4(mfr_id), hex4(dev_id)
            if mfr_hex != hex4(int(mfr_dir, 16)) or dev_hex != hex4(int(dev_dir, 16)):
                mismatches += 1
                # folder name wins (it is how the files are indexed on disk)
                mfr_hex, dev_hex = hex4(int(mfr_dir, 16)), hex4(int(dev_dir, 16))

            catalog[(mfr_hex, dev_hex)] = (mfr_name, dev_name)

    sys.stderr.write("\n")  # finish the progress line

    # Write TSV sorted by (mfr, devtype).
    with open(args.out, "w", encoding="utf-8", newline="\n") as out:
        out.write("mfr\tdevtype\tmanufacturer\tmodel\n")
        for (mfr_hex, dev_hex) in sorted(catalog):
            mfr_name, dev_name = catalog[(mfr_hex, dev_hex)]
            # strip any stray tab/newline from names so the TSV stays well-formed
            clean = lambda s: s.replace("\t", " ").replace("\r", " ").replace("\n", " ")
            mfr_name = clean(mfr_name)
            dev_name = clean(dev_name)
            out.write(f"{mfr_hex}\t{dev_hex}\t{mfr_name}\t{dev_name}\n")

    # Report, incl. device-type codes that appear under more than one maker
    # (expected for legacy wired devices; WirelessHART devices use the unique
    # expanded range, so this is informational).
    from collections import Counter
    dt_counts = Counter(dev for (_m, dev) in catalog)
    dupes = sorted(d for d, n in dt_counts.items() if n > 1)

    print(f"wrote {args.out}")
    print(f"  entries              : {len(catalog)}")
    print(f"  device-type folders  : {folders_seen}")
    print(f"  folders without .fhx : {no_fhx}")
    print(f"  .fhx not parseable   : {unparsed}")
    print(f"  id/folder mismatches : {mismatches} (folder name used)")
    print(f"  device-type codes shared across makers: {len(dupes)}"
          + (f"  e.g. {dupes[:8]}" if dupes else ""))


if __name__ == "__main__":
    main()
