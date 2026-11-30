"""Minimal command-line front-end (useful for scripting / debugging)."""
from __future__ import annotations

import argparse

from .extractor import ExtractOptions
from .firmware import Scanner
from .pipeline import run
from .util import Job, KitchenError


def main(argv=None):
    ap = argparse.ArgumentParser(prog="AndroidKitchen --cli",
                                 description="Extract APKs and configs from stock firmware")
    ap.add_argument("firmware", nargs="?")
    ap.add_argument("workspace", nargs="?")
    ap.add_argument("--all", action="store_true", help="process every partition")
    ap.add_argument("--parts", help="comma separated partition names")
    ap.add_argument("--full", action="store_true", help="full filesystem dump")
    ap.add_argument("--keep-images", action="store_true")
    ap.add_argument("--list", action="store_true", help="only list partitions")
    ap.add_argument("--base-dir", help="base images folder for incremental delta OTAs")
    ap.add_argument("--flash-script", action="store_true",
                    help="unpack ALL partitions and write flash_all.bat (no file extraction)")
    ap.add_argument("--current-slot-only", action="store_true",
                    help="flash script: write firmware to the current slot only")
    ap.add_argument("--diff", nargs=2, metavar=("OLD_WS", "NEW_WS"),
                    help="compare two workspaces or apk_list.csv files")
    ap.add_argument("--diff-out", help="write diff report (.md or .csv)")
    ap.add_argument("--boot-info", metavar="IMG", help="inspect boot/vendor_boot/vbmeta image")
    ap.add_argument("--unpack-boot", metavar="OUT_DIR", help="unpack boot/vendor_boot sections")
    ap.add_argument("--magisk-export", metavar="OUT_ZIP", help="build a Magisk module zip from APKs")
    ap.add_argument("--magisk-apks", help="comma-separated APK paths for --magisk-export")
    a = ap.parse_args(argv)

    job = Job(log=lambda m, lvl="info": print(("" if lvl == "info" else f"[{lvl}] ") + m))
    try:
        if a.diff:
            from .diff import diff_workspaces, format_diff_markdown, write_diff_csv
            d = diff_workspaces(a.diff[0], a.diff[1])
            md = format_diff_markdown(d)
            if a.diff_out:
                if a.diff_out.lower().endswith(".csv"):
                    write_diff_csv(d, a.diff_out)
                else:
                    with open(a.diff_out, "w", encoding="utf-8") as f:
                        f.write(md)
                print(f"Diff written: {a.diff_out}")
            else:
                print(md)
            return 0
        if a.boot_info:
            from .bootimg import inspect_boot_image, unpack_boot_image
            if a.unpack_boot:
                info, files = unpack_boot_image(a.boot_info, a.unpack_boot)
                print(f"Unpacked {info.kind} (v{info.header_version}): {len(files)} sections -> {a.unpack_boot}")
            else:
                info = inspect_boot_image(a.boot_info)
                print(f"{info.kind} (header v{info.header_version}, page {info.page_size})")
                if info.os_version:
                    print(f"  os_version: {info.os_version}  patch: {info.patch_level}")
                if info.cmdline:
                    print(f"  cmdline: {info.cmdline}")
                for k, v in info.fields.items():
                    print(f"  {k}: {v}")
                for s in info.sections:
                    print(f"  section: {s.name} ({s.size} B @ 0x{s.offset:x})")
                for desc in info.descriptors:
                    print(f"  avb: {desc}")
            return 0
        if a.magisk_export:
            from .magisk import build_magisk_module
            apks = [(p.strip(), None) for p in (a.magisk_apks or "").split(",") if p.strip()]
            out = build_magisk_module(apks, a.magisk_export)
            print(f"Magisk module written: {out}")
            return 0
        if not a.firmware or not a.workspace:
            ap.error("firmware and workspace are required unless using --diff, --boot-info, or --magisk-export")

        sc = Scanner(a.workspace, job, base_dir=a.base_dir)
        items = sc.scan(a.firmware)
        for it in items:
            print(f"  {'*' if it.selected else ' '} {it.name:16} {it.kind:12} {it.size_text:>10}  {it.origin}")
        if a.list:
            return 0
        if a.parts:
            want = set(a.parts.split(","))
            sel = [it for it in items if it.name in want]
        else:
            sel = [it for it in items if a.all or it.selected]
        if a.flash_script:
            sel = items if not a.parts else sel
            run(sel, a.workspace, ExtractOptions(), job, images_only=True,
                flash={"both_slots": not a.current_slot_only, "info": sc.ota_metadata,
                       "all_names": [i.name for i in items]})
            return 0
        run(sel, a.workspace, ExtractOptions(full=a.full), job, keep_images=a.keep_images)
    except KitchenError as e:
        print(f"error: {e}")
        return 1
    return 0
