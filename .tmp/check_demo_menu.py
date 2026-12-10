# -*- coding: utf-8 -*-
"""临时检查：GUI 示例菜单是否还保留旧靶场示例。"""
import sys
import tkinter as tk
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import gui  # noqa: E402

root = tk.Tk()
app = gui.App(root)
menu = root.nametowidget(app.demo_menu_btn["menu"])
count = menu.index("end")
labels = [menu.entrycget(i, "label") for i in range(count + 1)]
print("示例菜单共", len(labels), "项：")
for label in labels:
    print("  -", label)
root.destroy()
