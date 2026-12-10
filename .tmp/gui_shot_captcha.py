# -*- coding: utf-8 -*-
"""临时截图：高级选项里的“图片验证码”一栏。"""
import sys
import time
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
app.load_captcha_demo()
root.update_idletasks()
root.lift()
root.attributes("-topmost", True)
root.focus_force()
root.update()

app.notebook.select(app.tab_adv)
app.advanced_scroller.canvas.yview_moveto(0.0)
root.update_idletasks()
root.lift()
root.update()
time.sleep(0.4)
root.update()

x, y = root.winfo_rootx(), root.winfo_rooty()
w, h = root.winfo_width(), root.winfo_height()

try:
    from PIL import ImageGrab

    shot = ImageGrab.grab(bbox=(x, y, x + w, y + h))
    out = ROOT / ".tmp" / "gui_captcha.png"
    shot.save(out)
    print(out)
finally:
    root.destroy()
