"""Pure-Python parser and unpacker for Android boot, init_boot, vendor_boot, and vbmeta images."""
from __future__ import annotations

import os
import struct
from dataclasses import dataclass, field

from .util import KitchenError, safe_join

BOOT_MAGIC = b"ANDROID!"
VENDOR_BOOT_MAGIC = b"VNDRBOOT"
AVB_MAGIC = b"AVB0"

AVB_TAGS = {
    0: "Property",
    1: "Hashtree",
    2: "Hash",
    3: "KernelCmdline",
    4: "ChainPartition",
}


def _align(val: int, page_size: int) -> int:
    if page_size <= 0:
        return val
    return ((val + page_size - 1) // page_size) * page_size


def _guess_ramdisk_ext(data: bytes) -> str:
    if data[:2] == b"\x1f\x8b":
        return ".cpio.gz"
    if data[:4] in (b"\x04\x22\x4d\x18", b"\x02\x21\x4c\x18"):
        return ".cpio.lz4"
    if data[:4] == b"\x28\xb5\x2f\xfd":
        return ".cpio.zst"
    if data[:6] == b"\xfd7zXZ\x00":
        return ".cpio.xz"
    if data[:6] == b"070701":
        return ".cpio"
    return ".bin"


def _decode_os_version(packed: int) -> tuple[str, str]:
    if not packed:
        return "", ""
    os_ver = packed >> 11
    a = (os_ver >> 14) & 0x7F
    b = (os_ver >> 7) & 0x7F
    c = os_ver & 0x7F
    patch = packed & 0x7FF
    yr = 2000 + (patch >> 4)
    mo = patch & 0x0F
    return f"{a}.{b}.{c}", f"{yr:04d}-{mo:02d}"


@dataclass
class BootSection:
    name: str
    offset: int
    size: int
    ext: str = ".bin"


@dataclass
class ImageInspection:
    kind: str
    header_version: int = 0
    page_size: int = 4096
    os_version: str = ""
    patch_level: str = ""
    cmdline: str = ""
    fields: dict = field(default_factory=dict)
    sections: list[BootSection] = field(default_factory=list)
    descriptors: list[dict] = field(default_factory=list)


def inspect_boot_image(path: str) -> ImageInspection:
    """Parse boot.img / init_boot.img / vendor_boot.img / vbmeta.img headers."""
    with open(path, "rb") as f:
        f.seek(0, os.SEEK_END)
        fsize = f.tell()
        f.seek(0)
        head = f.read(4096)

    if len(head) < 64:
        raise KitchenError("Image file too small (< 64 bytes)")

    if head[:8] == BOOT_MAGIC:
        return _parse_boot(head, fsize)
    if head[:8] == VENDOR_BOOT_MAGIC:
        return _parse_vendor_boot(head, fsize)
    if head[:4] == AVB_MAGIC:
        with open(path, "rb") as f:
            buf = f.read(min(fsize, 1024 * 1024))
        return _parse_vbmeta(buf)
    raise KitchenError("Not a boot, vendor_boot, or vbmeta image")


def _parse_boot(head: bytes, fsize: int) -> ImageInspection:
    # Check header_version at offset 40 (v0-v2: unused/id[8] or page_size at 36)
    # In v3/v4, offset 8: kernel_size, ramdisk_size, os_version, header_size, reserved[4], header_version
    v3_hsize = struct.unpack_from("<I", head, 20)[0]
    v3_hver = struct.unpack_from("<I", head, 40)[0]
    if v3_hver in (3, 4) and v3_hsize in (1580, 1584):
        kernel_size, ramdisk_size, os_ver_raw, header_size = struct.unpack_from("<4I", head, 8)
        cmdline = head[44:44 + 1536].split(b"\x00", 1)[0].decode("utf-8", "replace")
        os_ver, patch = _decode_os_version(os_ver_raw)
        ps = 4096
        off = _align(header_size, ps)
        sections = []
        if kernel_size and off + kernel_size <= fsize:
            sections.append(BootSection("kernel", off, kernel_size, ".bin"))
        off = _align(off + kernel_size, ps)
        if ramdisk_size and off + ramdisk_size <= fsize:
            sections.append(BootSection("ramdisk", off, ramdisk_size, ".cpio"))
        sig_size = struct.unpack_from("<I", head, 1580)[0] if v3_hver == 4 and len(head) >= 1584 else 0
        return ImageInspection(
            kind="boot" if kernel_size else "init_boot",
            header_version=v3_hver,
            page_size=ps,
            os_version=os_ver,
            patch_level=patch,
            cmdline=cmdline,
            fields={"kernel_size": kernel_size, "ramdisk_size": ramdisk_size, "signature_size": sig_size},
            sections=sections,
        )

    # v0 / v1 / v2
    (kernel_size, _kaddr, ramdisk_size, _raddr, second_size, _saddr,
     _tags, page_size, header_version, os_ver_raw) = struct.unpack_from("<10I", head, 8)
    if page_size == 0 or page_size > 65536:
        page_size = 2048
    name = head[48:64].split(b"\x00", 1)[0].decode("utf-8", "replace")
    cmdline = head[64:576].split(b"\x00", 1)[0].decode("utf-8", "replace")
    os_ver, patch = _decode_os_version(os_ver_raw)
    off = page_size
    sections = []
    if kernel_size and off + kernel_size <= fsize:
        sections.append(BootSection("kernel", off, kernel_size, ".bin"))
    off = _align(off + kernel_size, page_size)
    if ramdisk_size and off + ramdisk_size <= fsize:
        sections.append(BootSection("ramdisk", off, ramdisk_size, ".cpio"))
    off = _align(off + ramdisk_size, page_size)
    if second_size and off + second_size <= fsize:
        sections.append(BootSection("second", off, second_size, ".bin"))
    off = _align(off + second_size, page_size)
    if header_version >= 1 and len(head) >= 1648:
        dtbo_size = struct.unpack_from("<I", head, 1632)[0]
        if dtbo_size and off + dtbo_size <= fsize:
            sections.append(BootSection("recovery_dtbo", off, dtbo_size, ".img"))
        off = _align(off + dtbo_size, page_size)
    if header_version >= 2 and len(head) >= 1660:
        dtb_size = struct.unpack_from("<I", head, 1648)[0]
        if dtb_size and off + dtb_size <= fsize:
            sections.append(BootSection("dtb", off, dtb_size, ".dtb"))

    return ImageInspection(
        kind="boot",
        header_version=header_version,
        page_size=page_size,
        os_version=os_ver,
        patch_level=patch,
        cmdline=cmdline,
        fields={"board_name": name, "kernel_size": kernel_size, "ramdisk_size": ramdisk_size,
                "second_size": second_size},
        sections=sections,
    )


def _parse_vendor_boot(head: bytes, fsize: int) -> ImageInspection:
    header_version, page_size, _kaddr, _raddr, vram_size = struct.unpack_from("<5I", head, 8)
    cmdline = head[28:28 + 2048].split(b"\x00", 1)[0].decode("utf-8", "replace")
    name = head[2080:2096].split(b"\x00", 1)[0].decode("utf-8", "replace")
    header_size, dtb_size = struct.unpack_from("<II", head, 2096)
    bootconfig_size = struct.unpack_from("<I", head, 2124)[0] if header_version >= 4 and len(head) >= 2128 else 0
    ps = page_size or 4096
    off = _align(header_size or 2112, ps)
    sections = []
    if vram_size and off + vram_size <= fsize:
        sections.append(BootSection("vendor_ramdisk", off, vram_size, ".cpio"))
    off = _align(off + vram_size, ps)
    if dtb_size and off + dtb_size <= fsize:
        sections.append(BootSection("dtb", off, dtb_size, ".dtb"))
    off = _align(off + dtb_size, ps)
    if header_version >= 4:
        table_size = struct.unpack_from("<I", head, 2112)[0] if len(head) >= 2116 else 0
        off = _align(off + table_size, ps)
        if bootconfig_size and off + bootconfig_size <= fsize:
            sections.append(BootSection("bootconfig", off, bootconfig_size, ".txt"))
    return ImageInspection(
        kind="vendor_boot",
        header_version=header_version,
        page_size=ps,
        cmdline=cmdline,
        fields={"board_name": name, "vendor_ramdisk_size": vram_size, "dtb_size": dtb_size,
                "bootconfig_size": bootconfig_size},
        sections=sections,
    )


def _parse_vbmeta(buf: bytes) -> ImageInspection:
    if len(buf) < 256:
        raise KitchenError("vbmeta image truncated (< 256 bytes)")
    maj, min_v = struct.unpack_from(">II", buf, 4)
    auth_size, aux_size = struct.unpack_from(">QQ", buf, 12)
    algo_type = struct.unpack_from(">I", buf, 28)[0]
    rollback_index = struct.unpack_from(">Q", buf, 112)[0]
    flags = struct.unpack_from(">I", buf, 120)[0]
    rollback_loc = struct.unpack_from(">I", buf, 124)[0]
    release_str = buf[128:176].split(b"\x00", 1)[0].decode("utf-8", "replace")

    descriptors = []
    # Descriptors live in the auxiliary data block after authentication data block
    aux_off = 256 + auth_size
    pos = aux_off
    aux_end = min(len(buf), aux_off + aux_size)
    while pos + 16 <= aux_end:
        tag, num_bytes = struct.unpack_from(">QQ", buf, pos)
        if num_bytes == 0 or pos + 16 + num_bytes > aux_end:
            break
        body = buf[pos + 16:pos + 16 + num_bytes]
        d = {"tag": AVB_TAGS.get(tag, f"Tag({tag})"), "size": num_bytes}
        if tag == 2 and len(body) >= 56:  # HashDescriptor
            img_size = struct.unpack_from(">Q", body, 0)[0]
            pname_len = struct.unpack_from(">I", body, 40)[0]
            pname = body[56:56 + pname_len].decode("utf-8", "replace") if 56 + pname_len <= len(body) else ""
            d["partition"] = pname
            d["image_size"] = img_size
        elif tag == 1 and len(body) >= 64:  # HashtreeDescriptor
            img_size = struct.unpack_from(">Q", body, 8)[0]
            pname_len = struct.unpack_from(">I", body, 56)[0]
            if 68 + pname_len <= len(body):
                d["partition"] = body[68:68 + pname_len].decode("utf-8", "replace")
            d["image_size"] = img_size
        elif tag == 4 and len(body) >= 12:  # ChainPartitionDescriptor
            slot_idx, pname_len = struct.unpack_from(">II", body, 0)
            if 12 + pname_len <= len(body):
                d["partition"] = body[12:12 + pname_len].decode("utf-8", "replace")
            d["rollback_index_location"] = slot_idx
        elif tag == 3 and len(body) >= 8:  # KernelCmdline
            _fl, clen = struct.unpack_from(">II", body, 0)
            d["cmdline"] = body[8:8 + clen].decode("utf-8", "replace")
        elif tag == 0 and len(body) >= 16:  # Property
            klen, vlen = struct.unpack_from(">QQ", body, 0)
            if 16 + klen + 1 + vlen <= len(body):
                d["key"] = body[16:16 + klen].decode("utf-8", "replace")
                d["value"] = body[16 + klen + 1:16 + klen + 1 + vlen].decode("utf-8", "replace")
        descriptors.append(d)
        pos += 16 + num_bytes

    return ImageInspection(
        kind="vbmeta",
        header_version=maj,
        fields={
            "avb_version": f"{maj}.{min_v}",
            "algorithm": algo_type,
            "flags": f"0x{flags:08x}",
            "rollback_index": rollback_index,
            "rollback_index_location": rollback_loc,
            "release_string": release_str,
        },
        descriptors=descriptors,
    )


def unpack_boot_image(path: str, out_dir: str) -> tuple[ImageInspection, list[str]]:
    """Unpack all sections of a boot/init_boot/vendor_boot image into out_dir."""
    info = inspect_boot_image(path)
    os.makedirs(out_dir, exist_ok=True)
    written: list[str] = []
    with open(path, "rb") as f:
        for sec in info.sections:
            f.seek(sec.offset)
            data = f.read(sec.size)
            ext = _guess_ramdisk_ext(data) if "ramdisk" in sec.name else sec.ext
            out_path = safe_join(out_dir, sec.name + ext)
            with open(out_path, "wb") as out:
                out.write(data)
            written.append(out_path)
    return info, written
