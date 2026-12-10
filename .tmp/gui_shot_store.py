# -*- coding: utf-8 -*-
"""临时截图：商城后台示例填好后的高级选项（预访问地址 + 附加请求头）。"""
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
app.load_store_demo()
root.update_idletasks()
root.lift()
root.attributes("-topmost", True)
root.focus_force()
root.update()

app.notebook.select(app.tab_adv)
app.advanced_scroller.canvas.yview_moveto(1.0)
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
    out = ROOT / ".tmp" / "gui_store.png"
    shot.save(out)
    print(out)
finally:
    root.destroy()
