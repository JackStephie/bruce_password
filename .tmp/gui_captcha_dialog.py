# -*- coding: utf-8 -*-
"""临时截图：手动输入验证码的弹窗。"""
import sys
import tkinter as tk
from pathlib import Path

try:
    import ctypes

    ctypes.windll.shcore.SetProcessDpiAwareness(1)
except Exception:
    pass

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import gui  # noqa: E402

root = tk.Tk()
app = gui.App(root)
root.update_idletasks()
root.update()

OUT = ROOT / ".tmp" / "gui_captcha_dialog.png"


def grab_and_close():
    tops = [w for w in root.winfo_children() if isinstance(w, tk.Toplevel)]
    if not tops:
        root.after(200, grab_and_close)
        return
    top = tops[0]
    top.update_idletasks()
    x, y = top.winfo_rootx(), top.winfo_rooty()
    w, h = top.winfo_width(), top.winfo_height()
    try:
        from PIL import ImageGrab

        ImageGrab.grab(bbox=(x, y, x + w, y + h)).save(OUT)
    finally:
        top.destroy()


root.after(1200, grab_and_close)
answer = app._ask_captcha_sync(str(ROOT / ".tmp" / "captcha_sample.png"))
print("dialog answer:", repr(answer))
print("screenshot:", OUT)
root.destroy()
