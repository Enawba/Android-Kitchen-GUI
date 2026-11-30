"""Comprehensive tests for all 6 new feature areas in Android-Kitchen-GUI."""
from __future__ import annotations

import bz2
import hashlib
import os
import stat
import struct
import sys
import tempfile
import zipfile

import brotli

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from kitchen.apkinfo import apk_details
from kitchen.bootimg import inspect_boot_image, unpack_boot_image
from kitchen.diff import diff_workspaces, format_diff_markdown, write_diff_csv
from kitchen.firmware import Scanner
from kitchen.fsbase import open_fs
from kitchen.magisk import build_magisk_module
from kitchen.payload import (
    OP_BROTLI_BSDIFF,
    OP_SOURCE_BSDIFF,
    OP_SOURCE_COPY,
    OP_ZERO,
    Payload,
)
from kitchen.util import Job, KitchenError, safe_join
from kitchen.vendor_formats import extract_update_app, scan_update_app


def _pb_varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _pb_field(fno: int, wt: int, val) -> bytes:
    key = _pb_varint((fno << 3) | wt)
    if wt == 0:
        return key + _pb_varint(val)
    if wt == 2:
        return key + _pb_varint(len(val)) + val
    raise ValueError(wt)


def test_f2fs(td: str):
    img = os.path.join(td, "f2fs_test.img")
    buf = bytearray(4096 * 64)
    # Superblock at 1024
    struct.pack_into("<I4x4I", buf, 1024, 0xF2F52010, 9, 3, 12, 9)
    struct.pack_into("<15I", buf, 1024 + 36, 4, 1, 1, 1, 1, 1, 0, 1, 2, 3, 4, 5, 3, 1, 2)
    # Checkpoint at blk 1
    struct.pack_into("<Q", buf, 4096, 1)
    struct.pack_into("<I", buf, 4096 + 108, 4092)
    # NAT at blk 3: ino 3 (root) -> blk 10, ino 4 (inline file) -> blk 11, ino 5 (block file) -> blk 12
    for nid, blk in [(3, 10), (4, 11), (5, 12)]:
        struct.pack_into("<BII", buf, 3 * 4096 + nid * 9, 0, nid, blk)

    # Root inode (ino=3) at blk 10: dir, inline_dentry (0x04)
    ino3 = 10 * 4096
    struct.pack_into("<HBBIIIQQ", buf, ino3, stat.S_IFDIR | 0o755, 0, 0x04, 0, 0, 2, 4096, 1)
    area_off = ino3 + 360 + 4
    area_len = 3688
    nr_inline = (area_len * 8) // ((11 + 8) * 8 + 1)
    tail = nr_inline * 19
    dentry_off = area_len - tail
    name_off = dentry_off + nr_inline * 11
    buf[area_off] = 0x03  # slots 0 and 1 used
    struct.pack_into("<IIHB", buf, area_off + dentry_off, 0, 4, 6, 1)  # ino=4, 'a.prop'
    buf[area_off + name_off:area_off + name_off + 6] = b"a.prop"
    struct.pack_into("<IIHB", buf, area_off + dentry_off + 11, 0, 5, 5, 1)  # ino=5, 'b.bin'
    buf[area_off + name_off + 8:area_off + name_off + 13] = b"b.bin"

    # File ino 4: inline_data (0x02) + inline_xattr (0x01)
    ino4 = 11 * 4096
    p4 = b"ro.test=1\n"
    struct.pack_into("<HBBIIIQQ", buf, ino4, stat.S_IFREG | 0o644, 0, 0x03, 1000, 2000, 1, len(p4), 1)
    buf[ino4 + 360 + 4:ino4 + 360 + 4 + len(p4)] = p4
    # Inline xattr at 360 + 923*4 - 200
    xa_off = ino4 + 360 + 923 * 4 - 200
    struct.pack_into("<I", buf, xa_off, 0xF2F52011)
    sel = b"u:object_r:system_file:s0\x00"
    struct.pack_into("<BBH", buf, xa_off + 16, 6, 7, len(sel))
    buf[xa_off + 20:xa_off + 27] = b"selinux"
    buf[xa_off + 27:xa_off + 27 + len(sel)] = sel

    # File ino 5: 5000 bytes across blocks 20 and 21
    ino5 = 12 * 4096
    p5 = b"X" * 4096 + b"Y" * 904
    struct.pack_into("<HBBIIIQQ", buf, ino5, stat.S_IFREG | 0o644, 0, 0x00, 0, 0, 1, len(p5), 2)
    struct.pack_into("<2I", buf, ino5 + 360, 20, 21)
    buf[20 * 4096:21 * 4096] = p5[:4096]
    buf[21 * 4096:21 * 4096 + 904] = p5[4096:]

    with open(img, "wb") as f:
        f.write(buf)

    r = open_fs(img)
    try:
        assert r.fs_type == "f2fs"
        ents = {e.path: e for e in r.walk()}
        assert set(ents) == {"", "a.prop", "b.bin"}
        assert r.read_bytes(ents["a.prop"]) == p4
        assert r.read_bytes(ents["b.bin"]) == p5
        assert r.xattrs(ents["a.prop"]).get("security.selinux") == "u:object_r:system_file:s0"
    finally:
        r.close()

    # Negative: safe_join traversal check
    try:
        safe_join(td, "../escape.txt")
        raise AssertionError("Expected KitchenError for path traversal")
    except KitchenError:
        pass


def test_delta_payload(td: str):
    base_dir = os.path.join(td, "base")
    os.makedirs(base_dir, exist_ok=True)
    bs = 4096
    src_blk0 = b"A" * bs
    src_blk1 = b"OldBlock1" + b"\x00" * (bs - 9)
    src_blk2 = b"OldBlock2" + b"\x00" * (bs - 9)
    with open(os.path.join(base_dir, "system.img"), "wb") as f:
        f.write(src_blk0 + src_blk1 + src_blk2)

    dst_blk1 = b"NewBlock1" + b"\x00" * (bs - 9)
    dst_blk2 = b"NewBlock2" + b"\x00" * (bs - 9)

    # Create BSDIFF40 patch for blk1
    diff1 = bytes((d - s) & 0xFF for s, d in zip(src_blk1, dst_blk1))
    ctrl1 = struct.pack("<QQQ", bs, 0, 0)
    cb1, db1, eb1 = bz2.compress(ctrl1), bz2.compress(diff1), bz2.compress(b"")
    patch1 = b"BSDIFF40" + struct.pack("<QQQ", len(cb1), len(db1), bs) + cb1 + db1 + eb1

    # Create BROTLI_BSDIFF patch for blk2
    diff2 = bytes((d - s) & 0xFF for s, d in zip(src_blk2, dst_blk2))
    raw2 = b"BSDIFF40" + struct.pack("<QQQ", len(ctrl1), len(diff2), bs) + ctrl1 + diff2
    patch2 = brotli.compress(raw2)

    data_blob = patch1 + patch2
    op0 = _pb_field(1, 0, OP_SOURCE_COPY) + _pb_field(4, 2, _pb_field(1, 0, 0) + _pb_field(2, 0, 1)) + _pb_field(6, 2, _pb_field(1, 0, 0) + _pb_field(2, 0, 1))
    op1 = (_pb_field(1, 0, OP_SOURCE_BSDIFF) + _pb_field(2, 0, 0) + _pb_field(3, 0, len(patch1))
           + _pb_field(4, 2, _pb_field(1, 0, 1) + _pb_field(2, 0, 1))
           + _pb_field(6, 2, _pb_field(1, 0, 1) + _pb_field(2, 0, 1)))
    op2 = (_pb_field(1, 0, OP_BROTLI_BSDIFF) + _pb_field(2, 0, len(patch1)) + _pb_field(3, 0, len(patch2))
           + _pb_field(4, 2, _pb_field(1, 0, 2) + _pb_field(2, 0, 1))
           + _pb_field(6, 2, _pb_field(1, 0, 2) + _pb_field(2, 0, 1)))
    op3 = _pb_field(1, 0, OP_ZERO) + _pb_field(6, 2, _pb_field(1, 0, 3) + _pb_field(2, 0, 1))

    part = (_pb_field(1, 2, b"system") + _pb_field(7, 2, _pb_field(1, 0, bs * 4))
            + _pb_field(8, 2, op0) + _pb_field(8, 2, op1) + _pb_field(8, 2, op2) + _pb_field(8, 2, op3))
    manifest = _pb_field(3, 0, bs) + _pb_field(13, 2, part)

    pbin = os.path.join(td, "delta_payload.bin")
    with open(pbin, "wb") as f:
        f.write(b"CrAU" + struct.pack(">QQI", 2, len(manifest), 0) + manifest + data_blob)

    p = Payload(pbin)
    try:
        assert p.is_incremental(p.partitions[0])
        out_img = os.path.join(td, "out_system.img")
        # Negative: without base_dir must raise KitchenError
        try:
            p.extract(p.partitions[0], out_img)
            raise AssertionError("Expected KitchenError without base_dir")
        except KitchenError:
            pass
        p.extract(p.partitions[0], out_img, base_dir=base_dir)
        with open(out_img, "rb") as f:
            got = f.read()
        assert got == src_blk0 + dst_blk1 + dst_blk2 + (b"\x00" * bs)
    finally:
        p.close()


def test_vendor_formats(td: str):
    # Huawei UPDATE.APP
    uapp = os.path.join(td, "UPDATE.APP")
    with open(uapp, "wb") as f:
        f.write(b"\x00" * 92)
        for name, data in [("BOOT", b"boot-data-123"), ("SYSTEM", b"sys-data-4567")]:
            hdr = bytearray(98)
            struct.pack_into("<III8sII", hdr, 0, 0xA55AAA55, 98, 0, b"HUAWEI\x00\x00", 1, len(data))
            hdr[56:56 + len(name)] = name.encode("ascii")
            f.write(hdr + data)
            rem = (98 + len(data)) % 4
            if rem:
                f.write(b"\x00" * (4 - rem))
    ents = scan_update_app(uapp)
    assert [e.name for e in ents] == ["boot", "system"]
    out = extract_update_app(uapp, ["boot"], os.path.join(td, "uapp_out"))
    assert len(out) == 1 and open(out[0][1], "rb").read() == b"boot-data-123"

    # Encrypted .ozip detection
    ozip = os.path.join(td, "test.ozip")
    with open(ozip, "wb") as f:
        f.write(b"OPPOENCRYPT!" + b"\x00" * 64)
    sc = Scanner(os.path.join(td, "ws_ozip"), Job(log=lambda *a: None))
    try:
        sc.scan(ozip)
        raise AssertionError("Expected KitchenError for encrypted .ozip")
    except KitchenError as e:
        assert "OPPOENCRYPT!" in str(e)


def test_boot_and_vbmeta(td: str):
    # boot.img v2
    bimg = os.path.join(td, "boot.img")
    ps = 2048
    kdata, rdata = b"KERN" * 16, b"\x1f\x8b" + b"RAMDISK" * 10
    hdr = bytearray(ps)
    hdr[:8] = b"ANDROID!"
    struct.pack_into("<10I", hdr, 8, len(kdata), 0, len(rdata), 0, 0, 0, 0, ps, 2, (14 << 14 | 0 << 7 | 0) << 11 | (24 << 4 | 11))
    hdr[64:64 + 13] = b"console=tty0\x00"
    with open(bimg, "wb") as f:
        f.write(hdr)
        f.write(kdata + b"\x00" * (ps - len(kdata)))
        f.write(rdata + b"\x00" * (ps - len(rdata)))
    info = inspect_boot_image(bimg)
    assert info.kind == "boot" and info.header_version == 2 and info.cmdline == "console=tty0"
    _, files = unpack_boot_image(bimg, os.path.join(td, "boot_out"))
    assert len(files) == 2

    # vbmeta.img (AVB0)
    vimg = os.path.join(td, "vbmeta.img")
    desc_body = struct.pack(">Q", 4096) + b"\x00" * 32 + struct.pack(">I", 4) + b"\x00" * 12 + b"boot"
    desc = struct.pack(">QQ", 2, len(desc_body)) + desc_body
    vhdr = bytearray(256)
    vhdr[:4] = b"AVB0"
    struct.pack_into(">II", vhdr, 4, 1, 0)
    struct.pack_into(">QQ", vhdr, 12, 0, len(desc))
    struct.pack_into(">QII", vhdr, 112, 5, 0, 0)
    vhdr[128:136] = b"avbtool\x00"
    with open(vimg, "wb") as f:
        f.write(vhdr + desc)
    vinfo = inspect_boot_image(vimg)
    assert vinfo.kind == "vbmeta" and vinfo.fields["rollback_index"] == 5
    assert vinfo.descriptors[0]["partition"] == "boot"


def test_apk_and_magisk(td: str):
    # Minimal binary AXML with <manifest package="com.test.app"> and <uses-permission android:name="android.permission.INTERNET"/>
    strings = ["manifest", "package", "com.test.app", "uses-permission", "name", "android.permission.INTERNET"]
    sp_data = bytearray()
    offs = []
    for s in strings:
        offs.append(len(sp_data))
        b = s.encode("utf-8")
        sp_data.extend(bytes([len(s), len(b)]) + b + b"\x00")
    while len(sp_data) % 4:
        sp_data.append(0)
    sp_hsize = 28
    sp_hdr = struct.pack("<HHIIIIII", 0x0001, sp_hsize, sp_hsize + len(strings) * 4 + len(sp_data),
                         len(strings), 0, 1 << 8, sp_hsize + len(strings) * 4, 0)
    sp_chunk = sp_hdr + struct.pack(f"<{len(strings)}I", *offs) + sp_data

    # Resource map: 0 for idx 0..3, 0x01010003 for idx 4 ("name")
    rmap_body = struct.pack("<5I", 0, 0, 0, 0, 0x01010003)
    rmap_chunk = struct.pack("<HHI", 0x0180, 8, 8 + len(rmap_body)) + rmap_body

    def start_elem(tag_idx, attr_name_idx, val_idx):
        attr = struct.pack("<iIiHBBI", -1, attr_name_idx, val_idx, 8, 0, 0x03, val_idx)
        return struct.pack("<HHIiiiiHHHHHH", 0x0102, 16, 36 + 20, 1, -1, -1, tag_idx, 20, 20, 1, 0, 0, 0) + attr

    body = sp_chunk + rmap_chunk + start_elem(0, 1, 2) + start_elem(3, 4, 5)
    axml = struct.pack("<HHI", 0x0003, 8, 8 + len(body)) + body

    apk_path = os.path.join(td, "TestApp.apk")
    with zipfile.ZipFile(apk_path, "w") as z:
        z.writestr("AndroidManifest.xml", axml)
        z.writestr("lib/arm64-v8a/libnative.so", b"\x7fELF")
        z.writestr("META-INF/CERT.RSA", b"FAKECERT")
    with open(apk_path, "ab") as f:
        f.write(b"APK Sig Block 42")

    det = apk_details(apk_path)
    assert det["package"] == "com.test.app"
    assert det["abis"] == ["arm64-v8a"]
    assert "android.permission.INTERNET" in det["permissions"]
    assert det["certs"][0]["sha256"] == hashlib.sha256(b"FAKECERT").hexdigest()
    assert det["has_v2_sig"] is True

    mod_zip = os.path.join(td, "magisk_mod.zip")
    build_magisk_module([(apk_path, "system/priv-app/TestApp/TestApp.apk")], mod_zip)
    with zipfile.ZipFile(mod_zip) as z:
        names = set(z.namelist())
        assert "module.prop" in names
        assert "META-INF/com/google/android/update-binary" in names
        assert "system/priv-app/TestApp/TestApp.apk" in names


def test_diff_workspaces(td: str):
    w1, w2 = os.path.join(td, "ws1"), os.path.join(td, "ws2")
    for w, ver, prop_v in [(w1, "1.0", "14"), (w2, "2.0", "15")]:
        os.makedirs(os.path.join(w, "configs", "system"), exist_ok=True)
        with open(os.path.join(w, "apk_list.csv"), "w", encoding="utf-8") as f:
            f.write("partition,path,package,versionName,versionCode,minSdk,targetSdk,privileged,size\n")
            f.write(f"system,priv-app/Settings/Settings.apk,com.android.settings,{ver},{ver[0]},34,34,yes,1000\n")
            if w == w2:
                f.write("product,app/NewApp/NewApp.apk,com.new.app,1.0,1,34,35,no,500\n")
        with open(os.path.join(w, "configs", "system", "build.prop"), "w", encoding="utf-8") as f:
            f.write(f"ro.build.version.release={prop_v}\n")
    d = diff_workspaces(w1, w2)
    assert len(d.apks) == 2
    assert len(d.prop_changes) == 1
    md = format_diff_markdown(d)
    assert "com.android.settings" in md and "com.new.app" in md
    csv_out = os.path.join(td, "diff.csv")
    write_diff_csv(d, csv_out)
    assert os.path.isfile(csv_out)


def main():
    with tempfile.TemporaryDirectory(prefix="kitchen_new_") as td:
        test_f2fs(td)
        test_delta_payload(td)
        test_vendor_formats(td)
        test_boot_and_vbmeta(td)
        test_apk_and_magisk(td)
        test_diff_workspaces(td)
    print("ALL NEW FEATURES TESTS PASSED")


if __name__ == "__main__":
    main()
