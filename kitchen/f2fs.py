"""Pure-Python read-only F2FS filesystem reader."""
from __future__ import annotations

import os
import stat
import struct

from .fsbase import Entry, FsReader, XATTR_CAPS, XATTR_SELINUX
from .util import KitchenError

F2FS_MAGIC = 0xF2F52010
F2FS_BLKSIZE = 4096

# i_inline flags
F2FS_INLINE_XATTR = 0x01
F2FS_INLINE_DATA = 0x02
F2FS_INLINE_DENTRY = 0x04
F2FS_DATA_EXIST = 0x08
F2FS_INLINE_DOTS = 0x10
F2FS_EXTRA_ATTR = 0x20

# i_flags
F2FS_ENCRYPT_FL = 0x00000800
F2FS_COMPR_FL = 0x00000004

# dentry file_type
FT_UNKNOWN = 0
FT_REG_FILE = 1
FT_DIR = 2
FT_CHRDEV = 3
FT_BLKDEV = 4
FT_FIFO = 5
FT_SOCK = 6
FT_SYMLINK = 7

# xattr name_index
F2FS_XATTR_INDEX_USER = 1
F2FS_XATTR_INDEX_POSIX_ACL_ACCESS = 2
F2FS_XATTR_INDEX_POSIX_ACL_DEFAULT = 3
F2FS_XATTR_INDEX_TRUSTED = 4
F2FS_XATTR_INDEX_SECURITY = 6

XATTR_PREFIX = {
    F2FS_XATTR_INDEX_USER: "user.",
    F2FS_XATTR_INDEX_POSIX_ACL_ACCESS: "system.posix_acl_access",
    F2FS_XATTR_INDEX_POSIX_ACL_DEFAULT: "system.posix_acl_default",
    F2FS_XATTR_INDEX_TRUSTED: "trusted.",
    F2FS_XATTR_INDEX_SECURITY: "security.",
}

# Constants for F2FS layout
NAT_ENTRY_SIZE = 9  # version (1B), ino (4B), block_addr (4B)
NAT_ENTRY_PER_BLOCK = F2FS_BLKSIZE // NAT_ENTRY_SIZE  # 455
ADDRS_PER_INODE = 923
ADDRS_PER_BLOCK = 1018
NIDS_PER_BLOCK = 1018
INLINE_XATTR_ADDRS = 50  # 200 bytes
F2FS_SLOT_LEN = 8
NR_DENTRY_IN_BLOCK = 214
SIZE_OF_DIR_ENTRY = 11
SIZE_OF_DENTRY_BITMAP = (NR_DENTRY_IN_BLOCK + 7) // 8  # 27
SIZE_OF_DENTRY_RESERVED = 3
F2FS_XATTR_MAGIC = 0xF2F52011
MAX_INLINE_DATA_SIZE = 3448  # default without extra_attr

NULL_ADDR = 0x00000000
NEW_ADDR = 0xFFFFFFFF


class F2fsReader(FsReader):
    """Read-only F2FS filesystem reader (4 KiB blocks, uncompressed)."""

    fs_type = "f2fs"

    def __init__(self, path: str):
        self.path = path
        self._fh = open(path, "rb")
        self._fh.seek(0, os.SEEK_END)
        self._file_size = self._fh.tell()

        sb = self._pread(1024, 1024)
        if len(sb) < 120:
            raise KitchenError("F2FS image truncated")
        magic = struct.unpack_from("<I", sb, 0)[0]
        if magic != F2FS_MAGIC:
            raise KitchenError(f"Not an F2FS image (magic 0x{magic:08x})")

        log_sectorsize, log_sectors_per_block, log_blocksize, log_blocks_per_seg = struct.unpack_from(
            "<IIII", sb, 8
        )
        self.block_size = 1 << log_blocksize
        if self.block_size != F2FS_BLKSIZE:
            raise KitchenError(f"Unsupported F2FS block size {self.block_size} (expected 4096)")
        self.blocks_per_seg = 1 << log_blocks_per_seg

        (
            self.segment_count,
            self.segment_count_ckpt,
            self.segment_count_sit,
            self.segment_count_nat,
            self.segment_count_ssa,
            self.segment_count_main,
            self.segment0_blkaddr,
            self.cp_blkaddr,
            self.sit_blkaddr,
            self.nat_blkaddr,
            self.ssa_blkaddr,
            self.main_blkaddr,
            self.root_ino,
            self.node_ino,
            self.meta_ino,
        ) = struct.unpack_from("<15I", sb, 36)

        self._nat_bitmap = b""
        self._nat_journal: dict[int, int] = {}
        self._nat_block_cache: dict[int, bytes] = {}
        self._load_checkpoint()

    def close(self):
        if self._fh:
            self._fh.close()
            self._fh = None

    def _pread(self, offset: int, size: int) -> bytes:
        if offset < 0 or offset >= self._file_size:
            return b""
        self._fh.seek(offset)
        return self._fh.read(size)

    def _read_block(self, blkaddr: int) -> bytes:
        if blkaddr == NULL_ADDR or blkaddr == NEW_ADDR:
            return b"\x00" * self.block_size
        off = blkaddr * self.block_size
        if off + self.block_size > self._file_size:
            return b""
        self._fh.seek(off)
        return self._fh.read(self.block_size)

    def _load_checkpoint(self):
        # F2FS stores two checkpoint packs: at cp_blkaddr and cp_blkaddr + blocks_per_seg
        cp1_addr = self.cp_blkaddr
        cp2_addr = self.cp_blkaddr + self.blocks_per_seg
        best_cp = None
        best_ver = -1
        best_addr = cp1_addr

        for addr in (cp1_addr, cp2_addr):
            blk = self._read_block(addr)
            if len(blk) < 192:
                continue
            ver = struct.unpack_from("<Q", blk, 0)[0]
            # Check trailer checkpoint_ver at offset 4096 - 8 if present, or accept valid ver
            crc_offset = struct.unpack_from("<I", blk, 108)[0]
            if ver > best_ver and crc_offset > 0:
                best_ver = ver
                best_cp = blk
                best_addr = addr

        if best_cp is None:
            # Fallback to cp1 even if crc_offset is 0 in minimal synthetic images
            best_cp = self._read_block(cp1_addr)
            best_addr = cp1_addr

        if len(best_cp) < 192:
            raise KitchenError("F2FS checkpoint block unreadable")

        sit_ver_bitmap_bytesize = struct.unpack_from("<I", best_cp, 100)[0]
        nat_ver_bitmap_bytesize = struct.unpack_from("<I", best_cp, 104)[0]
        cp_flags = struct.unpack_from("<I", best_cp, 40)[0]
        # sit_nat_version_bitmap starts at offset 192 in f2fs_checkpoint (without orphan/payload)
        # Note: in standard f2fs_checkpoint, sit_nat_version_bitmap[1] is at offset 192 (0xC0)
        bm_off = 192
        total_bm = sit_ver_bitmap_bytesize + nat_ver_bitmap_bytesize
        if bm_off + total_bm <= len(best_cp) and nat_ver_bitmap_bytesize > 0:
            self._nat_bitmap = best_cp[bm_off + sit_ver_bitmap_bytesize:bm_off + total_bm]

        # Check NAT journal in summary block if CP_COMPACT_SUM_FLAG (0x04) or normal summary
        # For CP_UMOUNT_FLAG (0x01), summary blocks follow checkpoint header
        # Summary block is at best_addr + 1 (if no orphan blocks)
        cp_pack_total_block_count = struct.unpack_from("<I", best_cp, 36)[0]
        if cp_pack_total_block_count >= 2:
            # Check if CP_COMPACT_SUM_FLAG (0x04) is set
            if cp_flags & 0x04:
                sum_blk = self._read_block(best_addr + 1)
                if len(sum_blk) >= 2:
                    n_nats = struct.unpack_from("<H", sum_blk, 0)[0]
                    if n_nats <= 450:
                        pos = 2
                        for _ in range(n_nats):
                            if pos + 13 > len(sum_blk):
                                break
                            nid = struct.unpack_from("<I", sum_blk, pos)[0]
                            _ver, _ino, blkaddr = struct.unpack_from("<BII", sum_blk, pos + 4)
                            self._nat_journal[nid] = blkaddr
                            pos += 13

    def _nat_blkaddr(self, nid: int) -> int:
        if nid in self._nat_journal:
            return self._nat_journal[nid]
        nat_blk_idx = nid // NAT_ENTRY_PER_BLOCK
        entry_idx = nid % NAT_ENTRY_PER_BLOCK
        # Determine which NAT copy (set 0 or set 1) via _nat_bitmap
        byte_i = nat_blk_idx >> 3
        bit_i = nat_blk_idx & 7
        copy = 1 if (byte_i < len(self._nat_bitmap) and (self._nat_bitmap[byte_i] & (1 << bit_i))) else 0

        # F2FS NAT layout: blocks alternate in segments of blocks_per_seg
        seg_off = nat_blk_idx // self.blocks_per_seg
        blk_in_seg = nat_blk_idx % self.blocks_per_seg
        phys_blk = self.nat_blkaddr + (seg_off * 2 + copy) * self.blocks_per_seg + blk_in_seg

        blk = self._nat_block_cache.get(phys_blk)
        if blk is None:
            blk = self._read_block(phys_blk)
            if len(self._nat_block_cache) > 256:
                self._nat_block_cache.clear()
            self._nat_block_cache[phys_blk] = blk
        if len(blk) < (entry_idx + 1) * NAT_ENTRY_SIZE:
            return NULL_ADDR
        _ver, _ino, blkaddr = struct.unpack_from("<BII", blk, entry_idx * NAT_ENTRY_SIZE)
        return blkaddr

    def _read_inode(self, ino: int) -> dict:
        blkaddr = self._nat_blkaddr(ino)
        if blkaddr in (NULL_ADDR, NEW_ADDR):
            raise KitchenError(f"F2FS inode {ino} has null NAT address")
        blk = self._read_block(blkaddr)
        if len(blk) < F2FS_BLKSIZE:
            raise KitchenError(f"F2FS inode {ino} block {blkaddr} truncated")

        mode, advise, inline_flags, uid, gid, links = struct.unpack_from("<HBBIII", blk, 0)
        size, blocks = struct.unpack_from("<QQ", blk, 16)
        flags = struct.unpack_from("<I", blk, 76)[0]
        xattr_nid = struct.unpack_from("<I", blk, 84)[0]

        extra_isize = 0
        if inline_flags & F2FS_EXTRA_ATTR:
            # i_extra_isize is at offset 360 (0x168) in f2fs_inode
            extra_isize = struct.unpack_from("<H", blk, 360)[0]
            if extra_isize > 128 or extra_isize % 4 != 0:
                extra_isize = 0

        inline_xattr_bytes = INLINE_XATTR_ADDRS * 4 if (inline_flags & F2FS_INLINE_XATTR) else 0
        addr_base = 360 + extra_isize
        # Total i_addr slots = ADDRS_PER_INODE (923), minus extra_isize/4, minus inline_xattr_addrs
        n_addrs = ADDRS_PER_INODE - (extra_isize // 4) - (inline_xattr_bytes // 4)
        if n_addrs < 0:
            n_addrs = 0
        addrs = list(struct.unpack_from(f"<{n_addrs}I", blk, addr_base))
        nids = list(struct.unpack_from("<5I", blk, 360 + ADDRS_PER_INODE * 4))

        inline_xattr_off = 360 + ADDRS_PER_INODE * 4 - inline_xattr_bytes
        inline_xattr_raw = blk[inline_xattr_off:inline_xattr_off + inline_xattr_bytes] if inline_xattr_bytes else b""

        return {
            "ino": ino,
            "mode": mode,
            "inline": inline_flags,
            "uid": uid,
            "gid": gid,
            "size": size,
            "flags": flags,
            "xattr_nid": xattr_nid,
            "extra_isize": extra_isize,
            "addr_base": addr_base,
            "addrs": addrs,
            "nids": nids,
            "inline_xattr": inline_xattr_raw,
            "raw_block": blk,
        }

    def _iter_data_blocks(self, inode: dict):
        """Yield physical block addresses for a regular/dir/symlink file."""
        for a in inode["addrs"]:
            yield a
        # Direct node blocks: nids[0], nids[1]
        for nid in inode["nids"][:2]:
            if nid:
                yield from self._iter_direct_node(nid)
        # Single indirect node blocks: nids[2], nids[3]
        for nid in inode["nids"][2:4]:
            if nid:
                yield from self._iter_indirect_node(nid, depth=1)
        # Double indirect node block: nids[4]
        if inode["nids"][4]:
            yield from self._iter_indirect_node(inode["nids"][4], depth=2)

    def _iter_direct_node(self, nid: int):
        blkaddr = self._nat_blkaddr(nid)
        if blkaddr in (NULL_ADDR, NEW_ADDR):
            return
        blk = self._read_block(blkaddr)
        if len(blk) < ADDRS_PER_BLOCK * 4:
            return
        for a in struct.unpack_from(f"<{ADDRS_PER_BLOCK}I", blk, 0):
            yield a

    def _iter_indirect_node(self, nid: int, depth: int):
        blkaddr = self._nat_blkaddr(nid)
        if blkaddr in (NULL_ADDR, NEW_ADDR):
            return
        blk = self._read_block(blkaddr)
        if len(blk) < NIDS_PER_BLOCK * 4:
            return
        child_nids = struct.unpack_from(f"<{NIDS_PER_BLOCK}I", blk, 0)
        for cnid in child_nids:
            if not cnid:
                continue
            if depth == 1:
                yield from self._iter_direct_node(cnid)
            else:
                yield from self._iter_indirect_node(cnid, depth=1)

    def _parse_dentry_block(self, blk: bytes, nr_dentry: int, bitmap_bytes: int, dentry_off: int, name_off: int):
        if len(blk) < name_off + nr_dentry * F2FS_SLOT_LEN:
            return
        bitmap = blk[0:bitmap_bytes]
        i = 0
        while i < nr_dentry:
            if not (bitmap[i >> 3] & (1 << (i & 7))):
                i += 1
                continue
            de_pos = dentry_off + i * SIZE_OF_DIR_ENTRY
            _hash, ino, name_len, file_type = struct.unpack_from("<IIHB", blk, de_pos)
            slots = max(1, (name_len + F2FS_SLOT_LEN - 1) // F2FS_SLOT_LEN)
            if name_len > 0 and i + slots <= nr_dentry:
                raw_name = blk[name_off + i * F2FS_SLOT_LEN:name_off + i * F2FS_SLOT_LEN + name_len]
                name = raw_name.decode("utf-8", "replace")
                if name not in (".", ".."):
                    yield name, ino, file_type
            i += slots

    def _iter_dir(self, inode: dict):
        if inode["inline"] & F2FS_INLINE_DENTRY:
            # Inline dentry sits in i_addr area, starting after inline_dots/reserved (4 bytes)
            # Layout: bitmap, reserved, dentries, filenames
            inline_bytes = len(inode["addrs"]) * 4
            # nr_inline_dentry = floor((inline_bytes * 8) / (11*8 + 8*8 + 1)) -> standard formula
            # In Linux f2fs: NR_INLINE_DENTRY = (MAX_INLINE_DATA * 8) / ((SIZE_OF_DIR_ENTRY + F2FS_SLOT_LEN) * 8 + 1)
            # Actually MAX_INLINE_DATA = inline_bytes - 4
            max_inline = max(0, inline_bytes - 4)
            nr_inline = (max_inline * 8) // ((SIZE_OF_DIR_ENTRY + F2FS_SLOT_LEN) * 8 + 1)
            bm_bytes = (nr_inline + 7) // 8
            # Linux reserves 1 byte or aligns: INLINE_DENTRY_BITMAP_SIZE
            # Exact layout in i_addr[1..]: bitmap[bm_bytes], pad, dentries[nr_inline * 11], names[nr_inline * 8]
            # Wait: i_addr[0] is reserved (4 bytes) for inline_dots/etc.
            area = inode["raw_block"][inode["addr_base"] + 4:inode["addr_base"] + inline_bytes]
            # Align dentry_off = bm_bytes + ((max_inline - bm_bytes) - nr_inline * (11 + 8))
            tail = nr_inline * (SIZE_OF_DIR_ENTRY + F2FS_SLOT_LEN)
            dentry_off = len(area) - tail
            name_off = dentry_off + nr_inline * SIZE_OF_DIR_ENTRY
            if dentry_off >= bm_bytes:
                yield from self._parse_dentry_block(area, nr_inline, bm_bytes, dentry_off, name_off)
            return

        total_blocks = (inode["size"] + self.block_size - 1) // self.block_size
        dentry_off = SIZE_OF_DENTRY_BITMAP + SIZE_OF_DENTRY_RESERVED
        name_off = dentry_off + NR_DENTRY_IN_BLOCK * SIZE_OF_DIR_ENTRY
        for idx, blkaddr in enumerate(self._iter_data_blocks(inode)):
            if idx >= total_blocks:
                break
            if blkaddr in (NULL_ADDR, NEW_ADDR):
                continue
            blk = self._read_block(blkaddr)
            yield from self._parse_dentry_block(blk, NR_DENTRY_IN_BLOCK, SIZE_OF_DENTRY_BITMAP, dentry_off, name_off)

    def walk(self):
        root_inode = self._read_inode(self.root_ino)
        root_entry = Entry("", self.root_ino, root_inode["mode"], root_inode["uid"], root_inode["gid"], root_inode["size"])
        yield root_entry
        stack = [("", root_inode)]
        seen = {self.root_ino}
        while stack:
            prefix, parent_inode = stack.pop(0)
            for name, ino, _ft in self._iter_dir(parent_inode):
                if ino in seen:
                    continue
                seen.add(ino)
                try:
                    child = self._read_inode(ino)
                except KitchenError:
                    continue
                rel = f"{prefix}/{name}" if prefix else name
                ent = Entry(rel, ino, child["mode"], child["uid"], child["gid"], child["size"])
                yield ent
                if ent.is_dir:
                    stack.append((rel, child))

    def iter_data(self, entry: Entry):
        inode = self._read_inode(entry.ino)
        if inode["flags"] & F2FS_ENCRYPT_FL:
            raise KitchenError(f"{entry.path}: encrypted F2FS file is not supported")
        if inode["flags"] & F2FS_COMPR_FL:
            raise KitchenError(f"{entry.path}: compressed F2FS file is not supported")
        size = inode["size"]
        if size == 0:
            return
        if inode["inline"] & F2FS_INLINE_DATA:
            # Inline data starts at i_addr[1] (offset addr_base + 4)
            start = inode["addr_base"] + 4
            avail = len(inode["addrs"]) * 4 - 4
            n = min(size, max(0, avail))
            yield inode["raw_block"][start:start + n]
            return

        rem = size
        for blkaddr in self._iter_data_blocks(inode):
            if rem <= 0:
                break
            n = min(rem, self.block_size)
            if blkaddr in (NULL_ADDR, NEW_ADDR):
                yield b"\x00" * n
            else:
                blk = self._read_block(blkaddr)
                yield blk[:n]
            rem -= n

    def _parse_xattr_buf(self, buf: bytes) -> dict:
        out = {}
        if len(buf) < 16:
            return out
        magic = struct.unpack_from("<I", buf, 0)[0]
        if magic != F2FS_XATTR_MAGIC:
            return out
        pos = 16  # sizeof(f2fs_xattr_header)
        while pos + 4 <= len(buf):
            name_index, name_len, value_len = struct.unpack_from("<BBH", buf, pos)
            if name_index == 0 and name_len == 0 and value_len == 0:
                break
            pos += 4
            if pos + name_len + value_len > len(buf):
                break
            name_bytes = buf[pos:pos + name_len]
            val = buf[pos + name_len:pos + name_len + value_len]
            pos += name_len + value_len
            # 4-byte aligned
            pos = (pos + 3) & ~3
            prefix = XATTR_PREFIX.get(name_index, "")
            key = prefix + name_bytes.decode("utf-8", "replace")
            if key == XATTR_SELINUX:
                out[key] = val.rstrip(b"\x00").decode("utf-8", "replace")
            elif key == XATTR_CAPS:
                out[key] = val
            else:
                out[key] = val
        return out

    def xattrs(self, entry: Entry) -> dict:
        inode = self._read_inode(entry.ino)
        out = {}
        if inode["inline_xattr"]:
            out.update(self._parse_xattr_buf(inode["inline_xattr"]))
        if inode["xattr_nid"]:
            blkaddr = self._nat_blkaddr(inode["xattr_nid"])
            if blkaddr not in (NULL_ADDR, NEW_ADDR):
                blk = self._read_block(blkaddr)
                out.update(self._parse_xattr_buf(blk[:F2FS_BLKSIZE - 24]))
        return out
