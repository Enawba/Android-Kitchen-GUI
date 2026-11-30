"""Export selected APKs into a flashable Magisk / KernelSU module zip."""
from __future__ import annotations

import os
import re
import zipfile

from .util import KitchenError

UPDATE_BINARY = """#!/sbin/sh
umask 022
ui_print() { echo "$1"; }
require_new_magisk() {
  ui_print "*******************************"
  ui_print " Please install Magisk v20.4+! "
  ui_print "*******************************"
  exit 1
}
OUTFD=$2
ZIPFILE=$3
mount /data 2>/dev/null
[ -f /data/adb/magisk/util_functions.sh ] || require_new_magisk
. /data/adb/magisk/util_functions.sh
[ $API -lt 23 ] && abort "- Unsupported API version: $API"
ui_print "- Installing module..."
install_module
exit 0
"""

UPDATER_SCRIPT = "#MAGISK\n"


def _sanitize_id(s: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_.-]+", "_", s.strip())
    return cleaned or "kitchen_apks"


def _target_relpath(apk_path: str, rel_hint: str | None = None) -> str:
    """Determine safe module-relative path under system/ for an APK."""
    if rel_hint:
        norm = rel_hint.replace("\\", "/").lstrip("/")
        parts = [p for p in norm.split("/") if p and p not in (".", "..")]
        if parts:
            if parts[0] in ("system", "system_ext", "product", "vendor", "odm"):
                if parts[0] != "system":
                    return "system/" + "/".join(parts)
                return "/".join(parts)
            return "system/" + "/".join(parts)
    base = os.path.basename(apk_path)
    stem = os.path.splitext(base)[0]
    return f"system/priv-app/{stem}/{base}"


def build_magisk_module(
    apks: list[tuple[str, str | None]],
    out_zip: str,
    module_id: str = "kitchen_apks",
    name: str = "Kitchen Exported APKs",
    version: str = "v1.0",
    author: str = "Android Kitchen",
    description: str = "Exported stock APKs packaged as a Magisk/KernelSU module.",
) -> str:
    """Create a flashable Magisk/KernelSU module zip from (apk_path, rel_hint) pairs."""
    if not apks:
        raise KitchenError("No APKs selected for Magisk module export")
    mod_id = _sanitize_id(module_id)
    prop = (
        f"id={mod_id}\n"
        f"name={name}\n"
        f"version={version}\n"
        f"versionCode=1\n"
        f"author={author}\n"
        f"description={description}\n"
    )
    os.makedirs(os.path.dirname(os.path.abspath(out_zip)), exist_ok=True)
    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr("META-INF/com/google/android/update-binary", UPDATE_BINARY)
        z.writestr("META-INF/com/google/android/updater-script", UPDATER_SCRIPT)
        z.writestr("module.prop", prop)
        for apk_path, rel_hint in apks:
            if not os.path.isfile(apk_path):
                raise KitchenError(f"APK not found: {apk_path}")
            arc = _target_relpath(apk_path, rel_hint)
            z.write(apk_path, arc)
    return out_zip
