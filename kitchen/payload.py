"""A/B OTA payload.bin dumper (full OTAs). No protobuf dependency."""
from __future__ import annotations

import bz2
import hashlib
import lzma
import os
import struct
import zipfile
from dataclasses import dataclass, field

from .util import KitchenError, SubFile

PAYLOAD_MAGIC = b"CrAU"

OP_REPLACE, OP_REPLACE_BZ, OP_MOVE, OP_BSDIFF = 0, 1, 2, 3
OP_SOURCE_COPY, OP_SOURCE_BSDIFF, OP_ZERO, OP_DISCARD = 4, 5, 6, 7
OP_REPLACE_XZ, OP_PUFFDIFF, OP_BROTLI_BSDIFF, OP_ZUCCHINI = 8, 9, 10, 11
OP_LZ4DIFF_BSDIFF, OP_LZ4DIFF_PUFFDIFF, OP_ZSTD = 12, 13, 14
DELTA_OPS = {OP_MOVE, OP_BSDIFF, OP_SOURCE_COPY, OP_SOURCE_BSDIFF, OP_PUFFDIFF,
             OP_BROTLI_BSDIFF, OP_ZUCCHINI, OP_LZ4DIFF_BSDIFF, OP_LZ4DIFF_PUFFDIFF}


# ---------------------------------------------------------------- tiny protobuf reader
def _varint(b, i):
    r = s = 0
    while True:
        c = b[i]
        i += 1
        r |= (c & 0x7F) << s
        if c < 0x80:
            return r, i
        s += 7


def _fields(b):
    """Yield (field_no, wire_type, value) for a protobuf message."""
    i, n = 0, len(b)
    while i < n:
        key, i = _varint(b, i)
        fno, wt = key >> 3, key & 7
        if wt == 0:
            v, i = _varint(b, i)
        elif wt == 1:
            v = struct.unpack_from("<Q", b, i)[0]
            i += 8
        elif wt == 2:
            ln, i = _varint(b, i)
            v = b[i:i + ln]
            i += ln
        elif wt == 5:
            v = struct.unpack_from("<I", b, i)[0]
            i += 4
        else:
            raise KitchenError(f"Unsupported protobuf wire type {wt}")
        yield fno, wt, v


@dataclass
class Extent:
    start_block: int = 0
    num_blocks: int = 0


@dataclass
class Operation:
    type: int = 0
    data_offset: int = 0
    data_length: int = 0
    src_extents: list = field(default_factory=list)
    dst_extents: list = field(default_factory=list)
    data_sha256: bytes = b""


@dataclass
class PartitionUpdate:
    name: str = ""
    size: int = 0
    operations: list = field(default_factory=list)


def _extent(b):
    e = Extent()
    for f, _, v in _fields(b):
        if f == 1:
            e.start_block = v
        elif f == 2:
            e.num_blocks = v
    return e


def _operation(b):
    op = Operation()
    for f, _, v in _fields(b):
        if f == 1:
            op.type = v
        elif f == 2:
            op.data_offset = v
        elif f == 3:
            op.data_length = v
        elif f == 4:
            op.src_extents.append(_extent(v))
        elif f == 6:
            op.dst_extents.append(_extent(v))
        elif f == 8:
            op.data_sha256 = bytes(v)
    return op


def _partition(b):
    p = PartitionUpdate()
    for f, _, v in _fields(b):
        if f == 1:
            p.name = bytes(v).decode()
        elif f == 7:  # new_partition_info
            for f2, _, v2 in _fields(v):
                if f2 == 1:
                    p.size = v2
        elif f == 8:
            p.operations.append(_operation(v))
    return p


def _decode_offt(buf: bytes) -> int:
    """Decode bsdiff 64-bit sign-magnitude integer (little-endian, MSB sign bit)."""
    val = int.from_bytes(buf, "little")
    if val & (1 << 63):
        return -(val & ((1 << 63) - 1))
    return val


def _apply_bsdiff(src: bytes, patch: bytes, is_brotli: bool = False) -> bytes:
    """Apply a BSDIFF40 or BROTLI_BSDIFF patch in pure Python."""
    if is_brotli:
        import brotli
        raw = brotli.decompress(patch)
        patch = raw
    if len(patch) < 32 or patch[:8] != b"BSDIFF40":
        raise KitchenError("Invalid BSDIFF40 patch header")
    ctrl_len = _decode_offt(patch[8:16])
    diff_len = _decode_offt(patch[16:24])
    new_size = _decode_offt(patch[24:32])
    if ctrl_len < 0 or diff_len < 0 or new_size < 0:
        raise KitchenError("Corrupt BSDIFF40 header lengths")
    ctrl_off = 32
    diff_off = ctrl_off + ctrl_len
    extra_off = diff_off + diff_len
    if extra_off > len(patch):
        raise KitchenError("Truncated BSDIFF40 patch")

    if is_brotli:
        ctrl_buf = patch[ctrl_off:diff_off]
        diff_buf = patch[diff_off:extra_off]
        extra_buf = patch[extra_off:]
    else:
        ctrl_buf = bz2.decompress(patch[ctrl_off:diff_off])
        diff_buf = bz2.decompress(patch[diff_off:extra_off])
        extra_buf = bz2.decompress(patch[extra_off:])

    out = bytearray(new_size)
    old_pos = 0
    new_pos = 0
    c_pos = 0
    d_pos = 0
    e_pos = 0
    while new_pos < new_size:
        if c_pos + 24 > len(ctrl_buf):
            raise KitchenError("Truncated BSDIFF40 control stream")
        add_len = _decode_offt(ctrl_buf[c_pos:c_pos + 8])
        copy_len = _decode_offt(ctrl_buf[c_pos + 8:c_pos + 16])
        seek_len = _decode_offt(ctrl_buf[c_pos + 16:c_pos + 24])
        c_pos += 24
        if add_len < 0 or copy_len < 0 or new_pos + add_len > new_size:
            raise KitchenError("Invalid BSDIFF40 control tuple")
        for i in range(add_len):
            s_byte = src[old_pos + i] if 0 <= old_pos + i < len(src) else 0
            d_byte = diff_buf[d_pos + i] if d_pos + i < len(diff_buf) else 0
            out[new_pos + i] = (s_byte + d_byte) & 0xFF
        new_pos += add_len
        old_pos += add_len
        d_pos += add_len
        if new_pos + copy_len > new_size:
            raise KitchenError("Invalid BSDIFF40 copy length")
        out[new_pos:new_pos + copy_len] = extra_buf[e_pos:e_pos + copy_len]
        new_pos += copy_len
        e_pos += copy_len
        old_pos += seek_len
    return bytes(out)


def _read_extents(fh, extents: list[Extent], bs: int) -> bytes:
    chunks = []
    for e in extents:
        fh.seek(e.start_block * bs)
        chunks.append(fh.read(e.num_blocks * bs))
    return b"".join(chunks)


class Payload:
    """Opened payload.bin (plain file or stored entry inside an OTA zip)."""

    def __init__(self, path: str, member: str | None = None):
        self.path = path
        self._fh = open(path, "rb")
        if member:
            self.f = zip_member_file(self._fh, path, member)
        else:
            self._fh.seek(0, 2)
            self.f = SubFile(self._fh, 0, self._fh.tell())
        hdr = self.f.pread(0, 24)
        if hdr[:4] != PAYLOAD_MAGIC:
            raise KitchenError("Not a payload.bin (CrAU magic missing)")
        version, manifest_size = struct.unpack(">QQ", hdr[4:20])
        if version == 1:
            sig_size, hsize = 0, 20
        else:
            sig_size = struct.unpack(">I", hdr[20:24])[0]
            hsize = 24
        manifest = self.f.pread(hsize, manifest_size)
        self.data_offset = hsize + manifest_size + sig_size
        self.block_size = 4096
        self.partitions: list[PartitionUpdate] = []
        self.dynamic_partitions: set[str] = set()   # partitions that live inside super
        for fno, _, v in _fields(manifest):
            if fno == 3:
                self.block_size = v
            elif fno == 13:
                self.partitions.append(_partition(v))
            elif fno == 15:  # DynamicPartitionMetadata
                for f2, _, grp in _fields(v):
                    if f2 == 1:  # DynamicPartitionGroup
                        for f3, _, val in _fields(grp):
                            if f3 == 3:  # partition_names
                                self.dynamic_partitions.add(bytes(val).decode())

    def close(self):
        self._fh.close()

    def is_incremental(self, part: PartitionUpdate) -> bool:
        return any(op.type in DELTA_OPS for op in part.operations)

    def extract(self, part: PartitionUpdate, out_path: str, job=None, verify=False,
                base_dir: str | None = None):
        is_delta = self.is_incremental(part)
        src_fh = None
        if is_delta:
            if not base_dir:
                raise KitchenError(f"{part.name}: incremental OTA payload requires a base images folder")
            base_img = os.path.join(base_dir, f"{part.name}.img")
            if not os.path.isfile(base_img):
                raise KitchenError(f"{part.name}: base image not found for delta OTA ({base_img})")
            src_fh = open(base_img, "rb")
        bs = self.block_size
        total = len(part.operations) or 1
        try:
            with open(out_path, "wb") as out:
                out.truncate(part.size)
                for idx, op in enumerate(part.operations):
                    if job:
                        job.check()
                        job.progress(idx, total, f"payload -> {part.name}")
                    if op.type in (OP_ZERO, OP_DISCARD):
                        continue  # file is pre-zeroed by truncate
                    if op.type == OP_SOURCE_COPY:
                        data = _read_extents(src_fh, op.src_extents, bs)
                    elif op.type == OP_MOVE:
                        # MOVE reads from target's own dst/src extents in full-image contexts
                        src_read = src_fh if src_fh else out
                        data = _read_extents(src_read, op.src_extents, bs)
                    else:
                        raw = self.f.pread(self.data_offset + op.data_offset, op.data_length)
                        if verify and op.data_sha256 and hashlib.sha256(raw).digest() != op.data_sha256:
                            raise KitchenError(f"{part.name}: checksum mismatch in operation {idx}")
                        if op.type == OP_REPLACE:
                            data = raw
                        elif op.type == OP_REPLACE_BZ:
                            data = bz2.decompress(raw)
                        elif op.type == OP_REPLACE_XZ:
                            data = lzma.decompress(raw)
                        elif op.type == OP_ZSTD:
                            import zstandard
                            data = zstandard.ZstdDecompressor().decompressobj().decompress(raw)
                        elif op.type in (OP_SOURCE_BSDIFF, OP_BSDIFF):
                            src_bytes = _read_extents(src_fh, op.src_extents, bs)
                            data = _apply_bsdiff(src_bytes, raw, is_brotli=False)
                        elif op.type == OP_BROTLI_BSDIFF:
                            src_bytes = _read_extents(src_fh, op.src_extents, bs)
                            data = _apply_bsdiff(src_bytes, raw, is_brotli=True)
                        else:
                            raise KitchenError(f"{part.name}: unsupported operation type {op.type}")
                    pos = 0
                    for e in op.dst_extents:
                        n = e.num_blocks * bs
                        out.seek(e.start_block * bs)
                        out.write(data[pos:pos + n])
                        pos += n
        finally:
            if src_fh is not None:
                src_fh.close()
        if job:
            job.progress(total, total, f"payload -> {part.name}")


def zip_member_file(fh, path, member) -> SubFile:
    """Return a random-access view of a STORED zip member (no extraction needed)."""
    with zipfile.ZipFile(path) as z:
        info = z.getinfo(member)
    if info.compress_type != zipfile.ZIP_STORED:
        raise KitchenError(f"{member} is compressed inside the zip")
    fh.seek(info.header_offset)
    lh = fh.read(30)
    if lh[:4] != b"PK\x03\x04":
        raise KitchenError("Bad zip local header")
    name_len, extra_len = struct.unpack("<HH", lh[26:30])
    return SubFile(fh, info.header_offset + 30 + name_len + extra_len, info.file_size)


def is_payload(head: bytes) -> bool:
    return head[:4] == PAYLOAD_MAGIC
