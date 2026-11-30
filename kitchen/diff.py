"""Compare two Android Kitchen workspaces (APKs, configs, build.prop, partition sizes)."""
from __future__ import annotations

import csv
import os
from dataclasses import dataclass, field


@dataclass
class ApkDiffItem:
    key: str          # package or relpath
    partition: str
    old_version: str
    new_version: str
    old_size: int
    new_size: int
    status: str       # added | removed | updated


@dataclass
class ConfigDiffItem:
    path: str
    status: str       # added | removed | modified
    detail: str = ""


@dataclass
class WorkspaceDiff:
    old_path: str
    new_path: str
    apks: list[ApkDiffItem] = field(default_factory=list)
    configs: list[ConfigDiffItem] = field(default_factory=list)
    prop_changes: list[tuple[str, str, str, str]] = field(default_factory=list)  # (file, key, old, new)
    part_sizes: list[tuple[str, int, int]] = field(default_factory=list)  # (part, old_bytes, new_bytes)


def _read_apk_csv(ws: str) -> dict[str, dict]:
    csv_path = ws if ws.lower().endswith(".csv") else os.path.join(ws, "apk_list.csv")
    rows: dict[str, dict] = {}
    if not os.path.isfile(csv_path):
        return rows
    with open(csv_path, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            key = row.get("package") or f"{row.get('partition', '')}/{row.get('path', '')}"
            if key in rows:
                key = f"{key} ({row.get('partition', '')}/{row.get('path', '')})"
            rows[key] = row
    return rows


def _read_props(path: str) -> dict[str, str]:
    props: dict[str, str] = {}
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                s = line.strip()
                if not s or s.startswith("#") or "=" not in s:
                    continue
                k, v = s.split("=", 1)
                props[k.strip()] = v.strip()
    except OSError:
        pass
    return props


def _scan_configs(ws: str) -> dict[str, str]:
    base = os.path.join(ws, "configs")
    out: dict[str, str] = {}
    if not os.path.isdir(base):
        return out
    for root, _, files in os.walk(base):
        for fn in files:
            full = os.path.join(root, fn)
            rel = os.path.relpath(full, base).replace("\\", "/")
            out[rel] = full
    return out


def _scan_part_sizes(ws: str) -> dict[str, int]:
    sizes: dict[str, int] = {}
    img_dir = os.path.join(ws, "images")
    if os.path.isdir(img_dir):
        for fn in os.listdir(img_dir):
            if fn.endswith(".img"):
                sizes[fn[:-4]] = os.path.getsize(os.path.join(img_dir, fn))
    cfg_dir = os.path.join(ws, "config")
    if os.path.isdir(cfg_dir):
        for fn in os.listdir(cfg_dir):
            if fn.endswith("_info.txt"):
                part = fn[:-9]
                if part in sizes:
                    continue
                try:
                    with open(os.path.join(cfg_dir, fn), encoding="utf-8") as f:
                        for line in f:
                            if line.startswith("image_size:"):
                                sizes[part] = int(line.split(":", 1)[1].strip())
                                break
                except (OSError, ValueError):
                    pass
    return sizes


def diff_workspaces(old_ws: str, new_ws: str) -> WorkspaceDiff:
    """Compare two extracted workspaces or apk_list.csv files."""
    res = WorkspaceDiff(old_path=old_ws, new_path=new_ws)

    # 1. APKs
    old_apks = _read_apk_csv(old_ws)
    new_apks = _read_apk_csv(new_ws)
    for key in sorted(set(old_apks) | set(new_apks)):
        o = old_apks.get(key)
        n = new_apks.get(key)
        if o is None:
            res.apks.append(ApkDiffItem(
                key, n.get("partition", ""), "", f"{n.get('versionName', '')} ({n.get('versionCode', '')})".strip(),
                0, int(n.get("size") or 0), "added"
            ))
        elif n is None:
            res.apks.append(ApkDiffItem(
                key, o.get("partition", ""), f"{o.get('versionName', '')} ({o.get('versionCode', '')})".strip(), "",
                int(o.get("size") or 0), 0, "removed"
            ))
        else:
            ov = f"{o.get('versionName', '')} ({o.get('versionCode', '')})".strip()
            nv = f"{n.get('versionName', '')} ({n.get('versionCode', '')})".strip()
            osize = int(o.get("size") or 0)
            nsize = int(n.get("size") or 0)
            if ov != nv or osize != nsize:
                res.apks.append(ApkDiffItem(key, n.get("partition", ""), ov, nv, osize, nsize, "updated"))

    # 2. Configs & build.prop
    old_cfg = _scan_configs(old_ws)
    new_cfg = _scan_configs(new_ws)
    for rel in sorted(set(old_cfg) | set(new_cfg)):
        if rel not in old_cfg:
            res.configs.append(ConfigDiffItem(rel, "added"))
        elif rel not in new_cfg:
            res.configs.append(ConfigDiffItem(rel, "removed"))
        else:
            with open(old_cfg[rel], "rb") as f1, open(new_cfg[rel], "rb") as f2:
                b1, b2 = f1.read(), f2.read()
            if b1 != b2:
                res.configs.append(ConfigDiffItem(rel, "modified", f"{len(b1)} -> {len(b2)} B"))
                if rel.endswith(".prop"):
                    p1 = _read_props(old_cfg[rel])
                    p2 = _read_props(new_cfg[rel])
                    for k in sorted(set(p1) | set(p2)):
                        if p1.get(k, "") != p2.get(k, ""):
                            res.prop_changes.append((rel, k, p1.get(k, "<missing>"), p2.get(k, "<missing>")))

    # 3. Partition sizes
    old_sz = _scan_part_sizes(old_ws)
    new_sz = _scan_part_sizes(new_ws)
    for p in sorted(set(old_sz) | set(new_sz)):
        if old_sz.get(p, 0) != new_sz.get(p, 0):
            res.part_sizes.append((p, old_sz.get(p, 0), new_sz.get(p, 0)))

    return res


def format_diff_markdown(d: WorkspaceDiff) -> str:
    lines = [
        f"# Firmware Diff Report",
        f"- **Old:** `{d.old_path}`",
        f"- **New:** `{d.new_path}`",
        "",
        f"## APKs ({len(d.apks)} changes)",
        "| Status | Partition | Package | Old | New |",
        "|---|---|---|---|---|",
    ]
    for a in d.apks:
        lines.append(f"| {a.status} | {a.partition} | {a.key} | {a.old_version} | {a.new_version} |")
    lines += ["", f"## Build/Prop Changes ({len(d.prop_changes)})"]
    for f, k, ov, nv in d.prop_changes:
        lines.append(f"- `{f}` `{k}`: `{ov}` -> `{nv}`")
    lines += ["", f"## Config Files ({len(d.configs)} changes)"]
    for c in d.configs:
        lines.append(f"- **{c.status}** `{c.path}` {c.detail}".rstrip())
    return "\n".join(lines) + "\n"


def write_diff_csv(d: WorkspaceDiff, out_path: str):
    with open(out_path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["kind", "status", "partition_or_file", "key", "old", "new"])
        for a in d.apks:
            w.writerow(["apk", a.status, a.partition, a.key, a.old_version, a.new_version])
        for f_name, k, ov, nv in d.prop_changes:
            w.writerow(["prop", "modified", f_name, k, ov, nv])
        for c in d.configs:
            w.writerow(["config", c.status, c.path, "", "", c.detail])
