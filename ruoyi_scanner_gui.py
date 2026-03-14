#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
RuoYi 漏洞扫描器 - 图形界面
仅用于授权的安全测试。
"""

import json
import queue
import threading
import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox, filedialog
from typing import Optional

# 导入扫描核心（与 ruoyi_vuln_scanner 同目录）
try:
    from ruoyi_vuln_scanner import run_scan
except ImportError:
    run_scan = None


def _default_font():
    try:
        return ("Microsoft YaHei UI", 9)
    except Exception:
        return ("TkDefaultFont", 10)


class RuoYiScannerGUI:
    def __init__(self):
        self.root = tk.Tk()
        self.root.title("RuoYi 漏洞综合检测工具")
        self.root.minsize(640, 520)
        self.root.geometry("720x580")

        self.log_queue = queue.Queue()
        self.scan_thread: Optional[threading.Thread] = None
        self.is_scanning = False

        self._build_ui()
        self._poll_log()

    def _build_ui(self):
        main = ttk.Frame(self.root, padding=10)
        main.pack(fill=tk.BOTH, expand=True)

        # ===== 输入区 =====
        input_frame = ttk.LabelFrame(main, text="扫描参数", padding=8)
        input_frame.pack(fill=tk.X, pady=(0, 6))

        ttk.Label(input_frame, text="目标网址:").grid(row=0, column=0, sticky=tk.W, padx=(0, 4), pady=4)
        self.var_url = tk.StringVar(value="http://127.0.0.1:80")
        self.entry_url = ttk.Entry(input_frame, textvariable=self.var_url, width=50)
        self.entry_url.grid(row=0, column=1, sticky=tk.EW, padx=4, pady=4)

        ttk.Label(input_frame, text="版本号:").grid(row=1, column=0, sticky=tk.W, padx=(0, 4), pady=4)
        self.var_version = tk.StringVar(value="")
        self.entry_version = ttk.Entry(input_frame, textvariable=self.var_version, width=20)
        self.entry_version.grid(row=1, column=1, sticky=tk.W, padx=4, pady=4)
        ttk.Label(input_frame, text="（可选，如 4.5.1 / 4.7.6）", foreground="gray").grid(row=1, column=2, sticky=tk.W, padx=2, pady=4)

        ttk.Label(input_frame, text="超时(秒):").grid(row=2, column=0, sticky=tk.W, padx=(0, 4), pady=4)
        self.var_timeout = tk.StringVar(value="15")
        self.entry_timeout = ttk.Entry(input_frame, textvariable=self.var_timeout, width=8)
        self.entry_timeout.grid(row=2, column=1, sticky=tk.W, padx=4, pady=4)

        self.var_skip_auth = tk.BooleanVar(value=False)
        ttk.Checkbutton(input_frame, text="跳过需登录的检测项", variable=self.var_skip_auth).grid(
            row=3, column=1, sticky=tk.W, padx=4, pady=4
        )

        input_frame.columnconfigure(1, weight=1)

        # ===== 按钮区 =====
        btn_frame = ttk.Frame(main)
        btn_frame.pack(fill=tk.X, pady=4)

        self.btn_scan = ttk.Button(btn_frame, text="开始检测", command=self._on_scan)
        self.btn_scan.pack(side=tk.LEFT, padx=(0, 6))

        self.btn_export = ttk.Button(btn_frame, text="导出报告(JSON)", command=self._on_export)
        self.btn_export.pack(side=tk.LEFT, padx=2)
        self.btn_export.state(["disabled"])

        self.btn_clear = ttk.Button(btn_frame, text="清空日志", command=self._on_clear)
        self.btn_clear.pack(side=tk.LEFT, padx=2)

        self.last_report = []

        # ===== 日志区 =====
        log_frame = ttk.LabelFrame(main, text="扫描日志与结果", padding=4)
        log_frame.pack(fill=tk.BOTH, expand=True, pady=(4, 0))

        self.text_log = scrolledtext.ScrolledText(
            log_frame, wrap=tk.WORD, height=18, font=_default_font(),
            state=tk.NORMAL
        )
        self.text_log.pack(fill=tk.BOTH, expand=True)
        self.text_log.tag_configure("success", foreground="#0a0")
        self.text_log.tag_configure("fail", foreground="#a00")
        self.text_log.tag_configure("info", foreground="#06c")

    def _poll_log(self):
        try:
            while True:
                msg = self.log_queue.get_nowait()
                self._append_log(msg)
        except queue.Empty:
            pass
        self.root.after(200, self._poll_log)

    def _append_log(self, msg: str):
        self.text_log.configure(state=tk.NORMAL)
        if msg.strip().startswith("[+]"):
            self.text_log.insert(tk.END, msg + "\n", "success")
        elif msg.strip().startswith("[-]"):
            self.text_log.insert(tk.END, msg + "\n", "fail")
        else:
            self.text_log.insert(tk.END, msg + "\n", "info")
        self.text_log.see(tk.END)
        self.text_log.configure(state=tk.NORMAL)

    def _log_callback(self, msg: str):
        self.log_queue.put(msg)

    def _on_scan(self):
        if run_scan is None:
            messagebox.showerror("错误", "无法导入 ruoyi_vuln_scanner.run_scan，请确保 ruoyi_vuln_scanner.py 在同一目录。")
            return

        url = self.var_url.get().strip()
        if not url:
            messagebox.showwarning("提示", "请输入目标网址。")
            return

        try:
            timeout = int(self.var_timeout.get().strip() or "15")
            if timeout < 1 or timeout > 120:
                raise ValueError("超时应在 1~120 秒")
        except ValueError as e:
            messagebox.showwarning("提示", f"超时无效: {e}")
            return

        self.is_scanning = True
        self.btn_scan.state(["disabled"])
        self.btn_export.state(["disabled"])
        self.last_report = []

        version = self.var_version.get().strip() or None
        skip_auth = self.var_skip_auth.get()

        def run():
            try:
                report = run_scan(
                    url,
                    timeout=timeout,
                    skip_auth_checks=skip_auth,
                    verify_ssl=False,
                    log_callback=self._log_callback,
                    version=version,
                )
                self.last_report.append(report)
            except Exception as e:
                self.log_queue.put(f"[!] 扫描异常: {e}")
            finally:
                self.root.after(0, self._scan_done)

        self.scan_thread = threading.Thread(target=run, daemon=True)
        self.scan_thread.start()

    def _scan_done(self):
        self.is_scanning = False
        self.btn_scan.state(["!disabled"])
        if self.last_report:
            self.btn_export.state(["!disabled"])
        messagebox.showinfo("完成", "扫描已结束。")

    def _on_export(self):
        if not self.last_report:
            messagebox.showinfo("提示", "暂无报告可导出，请先执行一次扫描。")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON 文件", "*.json"), ("所有文件", "*.*")],
            initialfile="ruoyi_scan_report.json",
        )
        if not path:
            return
        report = self.last_report[0]
        out = [{"name": n, "vulnerable": v, "detail": d} for n, v, d in report]
        try:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(out, f, ensure_ascii=False, indent=2)
            messagebox.showinfo("成功", f"报告已保存: {path}")
        except Exception as e:
            messagebox.showerror("错误", f"保存失败: {e}")

    def _on_clear(self):
        self.text_log.configure(state=tk.NORMAL)
        self.text_log.delete(1.0, tk.END)
        self.last_report = []
        self.btn_export.state(["disabled"])

    def run(self):
        self.root.mainloop()


def main():
    if run_scan is None:
        print("请将 ruoyi_scanner_gui.py 与 ruoyi_vuln_scanner.py 放在同一目录后运行。")
        return 1
    app = RuoYiScannerGUI()
    app.run()
    return 0


if __name__ == "__main__":
    exit(main())
