import sys, os, io, time
sys.path.insert(0, os.getcwd())
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
import tkinter as tk
import gui

calls = []
gui.messagebox.showinfo = lambda *a, **k: calls.append(a)
gui.messagebox.showwarning = lambda *a, **k: calls.append(a)
gui.messagebox.showerror = lambda *a, **k: calls.append(a)

root = tk.Tk(); app = gui.App(root)
for _ in range(4): root.update_idletasks(); root.update(); time.sleep(0.05)

app.load_json_demo()
print("json url:", app.url_var.get())
print("json verify:", app.verify_url_var.get())
print("json admin:", app.admin_url_var.get(), "| success_json:", app.success_json_var.get())

app.load_spa_demo()
print("spa url:", app.url_var.get())
print("spa unauth:", app.unauth_url_var.get(), "| verify_url:", repr(app.verify_url_var.get()))
print("dialogs shown:", calls)
print("log:", app.log_text.get("1.0", "end").strip().splitlines()[:4])
root.destroy()
