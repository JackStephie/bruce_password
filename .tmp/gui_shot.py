# -*- coding: utf-8 -*-
"""临时截图脚本：确认“失败 JSON 字段”在基本设置页里的排版。"""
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
app.load_json_demo()
root.update_idletasks()
root.lift()
root.attributes("-topmost", True)
root.focus_force()
root.update()

# 让滚动区域滚到“成功 / 失败判断”那一块
app.basic_scroller.canvas.yview_moveto(1.0)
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
    out = ROOT / ".tmp" / "gui_fail_json.png"
    shot.save(out)
    print(out)
finally:
    root.destroy()
