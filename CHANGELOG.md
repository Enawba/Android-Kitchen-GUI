# Changelog

## 1.1.0 (2026-12-01)

- **Added F2FS read-only reader** (`kitchen/f2fs.py`) supporting inline data/dentries,
  direct/indirect node blocks, and xattrs (`fs_config` / `file_contexts`).
- **Added incremental (delta) OTA support** in `kitchen/payload.py` (`SOURCE_COPY`,
  `SOURCE_BSDIFF`, `BROTLI_BSDIFF`) via `--base-dir` or the Options tab.
- **Added Huawei `UPDATE.APP` unpacker** and clear `.ozip` / `.ofp` encrypted container
  detection (`kitchen/vendor_formats.py`).
- **Added Browse tab** to inspect any ext4/EROFS/F2FS `.img` tree, metadata, and file
  previews without a full dump.
- **Added Compare tab & `--diff` CLI** (`kitchen/diff.py`) to diff two workspaces
  (APKs, `build.prop`, configs, partition sizes) with Markdown/CSV export.
- **Added Boot / AVB tab & `--boot-info` CLI** (`kitchen/bootimg.py`) to inspect and
  unpack `boot.img`, `init_boot.img`, `vendor_boot.img`, and `vbmeta.img`.
- **Enhanced APKs tab** with permissions, native ABIs, signing cert SHA-256 / v2-sig
  inspection, and **Export Magisk Module...** (`kitchen/magisk.py`).
- **GUI polish:** Light/Dark theme toggle, Windows drag-and-drop (`WM_DROPFILES`), and
  live ADB/Fastboot connected-device status bar.

## 1.0.1 (2026-11-28)

- **Fixed:** the *Build flash script*, *Extract selected* and *Cancel* buttons were cut
  off on lower-resolution screens or when the window wasn't maximised.
  - The action bar is now docked at the bottom, so the partition list and the log shrink
    instead.
  - On narrow windows the progress bar shrinks before the buttons do.
- **Fixed:** the log panel no longer collapses to nothing on short windows; it keeps at
  least about 110 px, and you can still drag the divider.
- **Fixed:** normal log lines were hard to read (light grey on white) on some Windows
  colour schemes. The log now uses dark text.
- The window now opens no larger than the screen, and its minimum size is smaller
  (760×480).

## 1.0.0 (2026-11-26)

- First release: extract APKs and configs from stock firmware (zip, tar/md5, payload.bin,
  super / sparse / sdat images, ext4 and EROFS).
- Flash-script generator for going back to stock (OnePlus-safe order).
