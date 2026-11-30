"""GUI helpers: Light/Dark themes, Windows WM_DROPFILES drag-and-drop, ADB/Fastboot probe."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys

THEMES = {
    "light": {
        "bg": "#f3f4f6",
        "fg": "#111827",
        "surface": "#ffffff",
        "text_bg": "#fbfbfb",
        "text_fg": "#1f1f1f",
        "muted": "#6b7280",
        "accent": "#0b57d0",
        "select_bg": "#dbeafe",
        "select_fg": "#111827",
        "tree_bg": "#ffffff",
        "tree_fg": "#111827",
        "head_bg": "#e5e7eb",
        "log": {"info": "#1f1f1f", "ok": "#1a7f37", "warn": "#b35900", "error": "#c62828", "head": "#0b57d0"},
    },
    "dark": {
        "bg": "#181a1f",
        "fg": "#e5e7eb",
        "surface": "#21252b",
        "text_bg": "#14161a",
        "text_fg": "#e5e7eb",
        "muted": "#9ca3af",
        "accent": "#60a5fa",
        "select_bg": "#2d4a77",
        "select_fg": "#ffffff",
        "tree_bg": "#1e2228",
        "tree_fg": "#e5e7eb",
        "head_bg": "#282c34",
        "log": {"info": "#e5e7eb", "ok": "#4ade80", "warn": "#fbbf24", "error": "#f87171", "head": "#60a5fa"},
    },
}


def apply_theme(app, mode: str):
    """Apply 'light' or 'dark' palette across ttk and tk widgets."""
    from tkinter import ttk
    pal = THEMES.get(mode, THEMES["light"])
    style = ttk.Style(app)
    if mode == "dark":
        if "clam" in style.theme_names():
            style.theme_use("clam")
    else:
        for t in ("vista", "winnative", "clam"):
            if t in style.theme_names():
                style.theme_use(t)
                break

    app.configure(background=pal["bg"])
    style.configure(".", background=pal["bg"], foreground=pal["fg"])
    style.configure("TFrame", background=pal["bg"])
    style.configure("TLabelframe", background=pal["bg"], foreground=pal["fg"])
    style.configure("TLabelframe.Label", background=pal["bg"], foreground=pal["fg"])
    style.configure("TLabel", background=pal["bg"], foreground=pal["fg"])
    style.configure("TCheckbutton", background=pal["bg"], foreground=pal["fg"])
    style.configure("TRadiobutton", background=pal["bg"], foreground=pal["fg"])
    style.configure("TNotebook", background=pal["bg"])
    style.configure("TNotebook.Tab", background=pal["head_bg"], foreground=pal["fg"], padding=(8, 4))
    style.map("TNotebook.Tab", background=[("selected", pal["surface"])])
    style.configure("Treeview", background=pal["tree_bg"], foreground=pal["tree_fg"],
                    fieldbackground=pal["tree_bg"], rowheight=24)
    style.map("Treeview", background=[("selected", pal["select_bg"])],
              foreground=[("selected", pal["select_fg"])])
    style.configure("Treeview.Heading", background=pal["head_bg"], foreground=pal["fg"])
    style.configure("TEntry", fieldbackground=pal["surface"], foreground=pal["fg"],
                    insertcolor=pal["fg"])
    if mode == "dark":
        style.configure("TButton", background=pal["head_bg"], foreground=pal["fg"])
    style.configure("Accent.TButton", font=("Segoe UI", 10, "bold"))
    style.configure("Title.TLabel", font=("Segoe UI", 11, "bold"))

    for attr in ("log_text", "txt_patterns", "txt_browse_preview", "txt_apk_detail", "txt_boot"):
        w = getattr(app, attr, None)
        if w is not None:
            w.configure(background=pal["text_bg"], foreground=pal["text_fg"],
                        insertbackground=pal["text_fg"])
    if hasattr(app, "log_text"):
        for lvl, col in pal["log"].items():
            app.log_text.tag_configure(lvl, foreground=col)


def enable_win_drop(widget, callback):
    """Enable OS file drag-and-drop onto a Tkinter window on Windows using ctypes."""
    if sys.platform != "win32":
        return False
    try:
        import ctypes
        from ctypes import wintypes

        hwnd = widget.winfo_id()
        shell32 = ctypes.windll.shell32
        user32 = ctypes.windll.user32

        GWL_WNDPROC = -4
        WM_DROPFILES = 0x0233

        if ctypes.sizeof(ctypes.c_void_p) == 8:
            SetWindowLongPtr = user32.SetWindowLongPtrW
            CallWindowProc = user32.CallWindowProcW
            LONG_PTR = ctypes.c_longlong
        else:
            SetWindowLongPtr = user32.SetWindowLongW
            CallWindowProc = user32.CallWindowProcW
            LONG_PTR = ctypes.c_long

        WNDPROC = ctypes.WINFUNCTYPE(LONG_PTR, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)
        SetWindowLongPtr.restype = LONG_PTR
        SetWindowLongPtr.argtypes = [wintypes.HWND, ctypes.c_int, LONG_PTR]
        CallWindowProc.restype = LONG_PTR
        CallWindowProc.argtypes = [LONG_PTR, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]

        shell32.DragAcceptFiles(hwnd, True)

        def py_wndproc(h, msg, wp, lp):
            if msg == WM_DROPFILES:
                count = shell32.DragQueryFileW(wp, 0xFFFFFFFF, None, 0)
                if count > 0:
                    buf = ctypes.create_unicode_buffer(1024)
                    shell32.DragQueryFileW(wp, 0, buf, 1024)
                    path = buf.value
                    if path:
                        widget.after(0, lambda p=path: callback(p))
                shell32.DragFinish(wp)
                return 0
            return CallWindowProc(old_proc, h, msg, wp, lp)

        cb = WNDPROC(py_wndproc)
        old_proc = SetWindowLongPtr(hwnd, GWL_WNDPROC, ctypes.cast(cb, ctypes.c_void_p).value)
        widget._win_drop_cb = cb  # keep reference alive
        return True
    except Exception:
        return False


def _find_tool(name: str) -> str | None:
    exe = name + (".exe" if sys.platform == "win32" else "")
    for cand in (
        os.path.join(os.getcwd(), "platform-tools", exe),
        os.path.join(os.getcwd(), exe),
        shutil.which(name),
    ):
        if cand and os.path.isfile(cand):
            return cand
    return None


def query_connected_device() -> tuple[str, bool]:
    """Probe adb and fastboot briefly; returns (status_label, connected)."""
    kw = {"capture_output": True, "text": True, "timeout": 1.5}
    if sys.platform == "win32":
        kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)

    fb = _find_tool("fastboot")
    if fb:
        try:
            r = subprocess.run([fb, "devices"], **kw)
            lines = [l.strip() for l in r.stdout.splitlines() if l.strip()]
            if lines:
                serial = lines[0].split()[0]
                prod = ""
                slot = ""
                try:
                    g = subprocess.run([fb, "getvar", "product"], **kw)
                    for ln in (g.stdout + "\n" + g.stderr).splitlines():
                        if ln.lower().startswith("product:"):
                            prod = ln.split(":", 1)[1].strip()
                    g2 = subprocess.run([fb, "getvar", "current-slot"], **kw)
                    for ln in (g2.stdout + "\n" + g2.stderr).splitlines():
                        if ln.lower().startswith("current-slot:"):
                            slot = ln.split(":", 1)[1].strip()
                except Exception:
                    pass
                info = f"Fastboot: {prod or serial}" + (f" (slot {slot})" if slot else "")
                return info, True
        except Exception:
            pass

    adb = _find_tool("adb")
    if adb:
        try:
            r = subprocess.run([adb, "devices"], **kw)
            lines = [l.strip() for l in r.stdout.splitlines()[1:] if l.strip() and "device" in l]
            if lines:
                serial = lines[0].split()[0]
                model = ""
                try:
                    g = subprocess.run([adb, "shell", "getprop", "ro.product.model"], **kw)
                    model = g.stdout.strip()
                except Exception:
                    pass
                return f"ADB: {model or serial}", True
        except Exception:
            pass

    if not fb and not adb:
        return "Device: adb/fastboot not in PATH", False
    return "Device: none connected", False
