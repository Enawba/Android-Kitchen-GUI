"""Support for vendor firmware containers: Huawei UPDATE.APP and Oppo/Realme .ozip / .ofp."""
from __future__ import annotations

import os
import struct
from dataclasses import dataclass

from .util import KitchenError, safe_join

HUAWEI_MAGIC = 0xA55AAA55  # little-endian bytes: 55 AA 5A A5
OZIP_MAGIC = b"OPPOENCRYPT!"


@dataclass
class UpdateAppEntry:
    name: str
    offset: int
    size: int
    header_offset: int
    module_id: int = 0
    date: str = ""
    time: str = ""


def is_update_app(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            head = f.read(128)
        # UPDATE.APP has a 92-byte preamble or starts with 55 AA 5A A5
        return (
            (len(head) >= 4 and struct.unpack_from("<I", head, 0)[0] == HUAWEI_MAGIC)
            or (len(head) >= 96 and struct.unpack_from("<I", head, 92)[0] == HUAWEI_MAGIC)
        )
    except OSError:
        return False


def scan_update_app(path: str) -> list[UpdateAppEntry]:
    """Parse Huawei UPDATE.APP partition table."""
    entries: list[UpdateAppEntry] = []
    with open(path, "rb") as f:
        f.seek(0, os.SEEK_END)
        fsize = f.tell()
        pos = 0
        # Check optional 92-byte header
        f.seek(0)
        head = f.read(96)
        if len(head) >= 96 and struct.unpack_from("<I", head, 0)[0] != HUAWEI_MAGIC:
            if struct.unpack_from("<I", head, 92)[0] == HUAWEI_MAGIC:
                pos = 92

        seen_names: dict[str, int] = {}
        while pos + 98 <= fsize:
            f.seek(pos)
            hdr = f.read(98)
            if len(hdr) < 98:
                break
            magic = struct.unpack_from("<I", hdr, 0)[0]
            if magic != HUAWEI_MAGIC:
                break
            hdr_len, _unk1, hw_id, _seq, data_len = struct.unpack_from("<II8sII", hdr, 4)
            date_b = hdr[24:40].split(b"\x00", 1)[0].decode("ascii", "replace")
            time_b = hdr[40:56].split(b"\x00", 1)[0].decode("ascii", "replace")
            mod_name = hdr[56:72].split(b"\x00", 1)[0].decode("ascii", "replace").strip()
            if hdr_len < 98 or pos + hdr_len + data_len > fsize:
                break
            base_name = mod_name.lower() or f"part_{len(entries)}"
            cnt = seen_names.get(base_name, 0)
            seen_names[base_name] = cnt + 1
            name = base_name if cnt == 0 else f"{base_name}_{cnt}"
            data_off = pos + hdr_len
            entries.append(UpdateAppEntry(
                name=name,
                offset=data_off,
                size=data_len,
                header_offset=pos,
                date=date_b,
                time=time_b,
            ))
            # Next header is 4-byte aligned after data
            next_pos = data_off + data_len
            rem = next_pos % 4
            if rem:
                next_pos += 4 - rem
            pos = next_pos
    if not entries:
        raise KitchenError("No valid Huawei UPDATE.APP entries found")
    return entries


def extract_update_app(path: str, names: list[str] | None, out_dir: str, job=None) -> list[tuple[str, str]]:
    """Extract selected (or all) partitions from Huawei UPDATE.APP."""
    entries = scan_update_app(path)
    want = set(names) if names is not None else None
    os.makedirs(out_dir, exist_ok=True)
    produced: list[tuple[str, str]] = []
    with open(path, "rb") as f:
        for ent in entries:
            if want is not None and ent.name not in want:
                continue
            if job:
                job.check()
                job.log(f"UPDATE.APP -> {ent.name} ({ent.size} bytes)")
            out_path = safe_join(out_dir, f"{ent.name}.img")
            f.seek(ent.offset)
            rem = ent.size
            with open(out_path, "wb") as out:
                while rem > 0:
                    chunk = f.read(min(rem, 1024 * 1024))
                    if not chunk:
                        break
                    out.write(chunk)
                    rem -= len(chunk)
            produced.append((ent.name, out_path))
    return produced


def check_oppo_encrypted(path: str) -> str | None:
    """Return a descriptive error if path is an encrypted Oppo/Realme .ozip or .ofp, else None."""
    low = path.lower()
    with open(path, "rb") as f:
        head = f.read(32)
    if head.startswith(OZIP_MAGIC):
        return (
            "Encrypted Oppo/Realme .ozip detected (OPPOENCRYPT!). "
            "A device/build-specific AES key is required to decrypt .ozip packages."
        )
    if low.endswith(".ofp"):
        if head[:4] == b"PK\x03\x04":
            return None
        return (
            "Encrypted Oppo/Realme .ofp detected. "
            "Proprietary Qualcomm/MTK key derivation is required to unpack encrypted .ofp files."
        )
    return None
