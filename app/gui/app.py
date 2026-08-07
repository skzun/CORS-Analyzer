import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import asyncio
import json
import threading
import webbrowser
from pathlib import Path
from typing import Optional

from app.core.analyzer import CorsAnalyzer
from app.core.origin_generator import generate_test_origins
from app.adapters.http.httpx_client import HttpxClient
from app.domain.entities.finding import Finding, Severity, ConfidenceLevel
from app.config.settings import settings


SEVERITY_COLORS = {
    "critical": "#C00000",
    "high": "#ED7D31",
    "medium": "#FFC000",
    "low": "#70AD47",
    "info": "#4472C4",
}
SEVERITY_BG = {
    "critical": "#FCE4EC",
    "high": "#FFF3E0",
    "medium": "#FFFDE7",
    "low": "#E8F5E9",
    "info": "#E3F2FD",
}
CONFIDENCE_COLORS = {
    "confirmed_exploitable": "#C00000",
    "potentially_exploitable": "#ED7D31",
    "insecure_config": "#4472C4",
}


class SeverityBar(ttk.Frame):
    def __init__(self, parent):
        super().__init__(parent)
        self._bars = {}
        for i, (label, key, color) in enumerate([
            ("Critical", "critical", "#C00000"),
            ("High", "high", "#ED7D31"),
            ("Medium", "medium", "#FFC000"),
            ("Low", "low", "#70AD47"),
            ("Info", "info", "#4472C4"),
        ]):
            frame = tk.Frame(self, bg=color, bd=0, highlightthickness=0)
            frame.grid(row=0, column=i, sticky="nsew", padx=1)
            lbl = tk.Label(frame, text="0", fg="white",
                           bg=color, font=("Segoe UI", 9, "bold"))
            lbl.pack(fill=tk.BOTH, expand=True)
            tk.Label(frame, text=label, fg="white",
                     bg=color, font=("Segoe UI", 7)).pack()
            self._bars[key] = lbl
            self.columnconfigure(i, weight=1)

    def update(self, counts: dict[str, int]):
        for key, count in counts.items():
            if key in self._bars:
                self._bars[key].config(text=str(count))


class FindingDialog(tk.Toplevel):
    def __init__(self, parent, finding: Finding):
        super().__init__(parent)
        self.title("Finding Details")
        self.geometry("750x600")
        self.resizable(True, True)
        self.transient(parent)
        self.grab_set()

        sev = finding.severity.value if hasattr(finding.severity, "value") else str(finding.severity)
        conf = finding.confidence.value if hasattr(finding.confidence, "value") else str(finding.confidence) if finding.confidence else ""
        conf_color = CONFIDENCE_COLORS.get(conf, "#333")
        bg = SEVERITY_BG.get(sev, "#FFF")
        color = SEVERITY_COLORS.get(sev, "#000")

        header = tk.Frame(self, bg=bg, padx=16, pady=12)
        header.pack(fill=tk.X)
        tk.Label(header, text=finding.type.value if hasattr(finding.type, "value") else str(finding.type),
                 font=("Segoe UI", 14, "bold"), bg=bg, fg=color).pack(anchor=tk.W)
        info_text = f"Severity: {sev.upper()} | CVSS: {finding.cvss_score} | CWE: {finding.cwe_id}"
        if conf:
            info_text += f" | Confidence: {conf}"
        tk.Label(header, text=info_text, font=("Segoe UI", 9), bg=bg, fg="#333").pack(anchor=tk.W, pady=(4, 0))

        nb = ttk.Notebook(self)
        nb.pack(fill=tk.BOTH, expand=True, padx=8, pady=8)

        self._add_tab(nb, "General", [
            ("URL", finding.url),
            ("Method", finding.method),
            ("Framework", finding.framework or "N/A"),
            ("Auth Present", "Yes" if finding.has_auth else "No"),
            ("Auth Type", finding.auth_type or "N/A"),
            ("Policy Hash", finding.policy_hash or "N/A"),
            ("CVSS Score", str(finding.cvss_score)),
            ("CWE ID", finding.cwe_id),
        ])
        self._add_tab(nb, "Description", [
            ("Title", finding.title or "N/A"),
            ("Description", finding.description or "N/A"),
        ])
        if finding.evidence:
            self._add_tab(nb, "Evidence", [
                ("Evidence", finding.evidence[:5000]),
            ])
        if finding.remediation:
            self._add_tab(nb, "Remediation", [
                ("Remediation", finding.remediation),
            ])
        if finding.request_headers:
            headers_str = json.dumps(finding.request_headers, indent=2)
            self._add_tab(nb, "Request Headers", [
                ("Headers", headers_str),
            ])
        if finding.response_headers:
            # Show only relevant CORS headers to avoid clutter
            cors_keys = {"access-control-allow-origin", "access-control-allow-credentials",
                         "access-control-allow-methods", "access-control-allow-headers",
                         "access-control-expose-headers", "access-control-max-age", "vary"}
            cors_hdrs = {k: v for k, v in finding.response_headers.items() if k.lower() in cors_keys}
            self._add_tab(nb, "CORS Response", [
                ("Headers", json.dumps(cors_hdrs, indent=2)),
            ])
        if finding.references:
            self._add_tab(nb, "References", [
                ("References", "\n".join(finding.references)),
            ])

        btn_frame = ttk.Frame(self, padding=8)
        btn_frame.pack(fill=tk.X)
        ttk.Button(btn_frame, text="Close", command=self.destroy).pack(side=tk.RIGHT)

    def _add_tab(self, nb: ttk.Notebook, title: str, rows: list[tuple[str, str]]):
        frame = ttk.Frame(nb, padding=12)
        nb.add(frame, text=title)
        canvas = tk.Canvas(frame, highlightthickness=0)
        scrollbar = ttk.Scrollbar(frame, orient=tk.VERTICAL, command=canvas.yview)
        inner = ttk.Frame(canvas)
        inner.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.create_window((0, 0), window=inner, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)
        for i, (label, value) in enumerate(rows):
            ttk.Label(inner, text=label + ":", font=("Segoe UI", 9, "bold")).grid(
                row=i, column=0, sticky=tk.NW, pady=(0, 6), padx=(0, 8))
            txt = tk.Text(inner, height=max(3, min(12, value.count("\n") + 2)),
                          wrap=tk.WORD, font=("Consolas", 9),
                          relief=tk.FLAT, bg="#F5F5F5", padx=8, pady=4)
            txt.insert("1.0", value)
            txt.config(state=tk.DISABLED)
            txt.grid(row=i, column=1, sticky=tk.NSEW, pady=(0, 6))
            inner.columnconfigure(1, weight=1)
        canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)


class CorsAnalyzerGUI:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title(f"CORS Analyzer v{settings.version}")
        self.root.geometry("1200x800")
        self.root.minsize(900, 600)

        if settings.is_windows:
            try:
                self.root.iconbitmap(default="")
            except Exception:
                pass

        self._findings: list[Finding] = []
        self._filtered: list[Finding] = []
        self._scanning = False

        self._build_menu()
        self._build_ui()
        self._setup_styles()
        self._center_window()

    def _center_window(self):
        self.root.update_idletasks()
        w = self.root.winfo_width()
        h = self.root.winfo_height()
        sw = self.root.winfo_screenwidth()
        sh = self.root.winfo_screenheight()
        self.root.geometry(f"{w}x{h}+{(sw-w)//2}+{(sh-h)//2}")

    def _setup_styles(self):
        style = ttk.Style()
        try:
            style.theme_use("vista" if settings.is_windows else "clam")
        except Exception:
            pass

    def _build_menu(self):
        menubar = tk.Menu(self.root)
        file_menu = tk.Menu(menubar, tearoff=0)
        file_menu.add_command(label="Export JSON...", command=self._on_export_json, accelerator="Ctrl+E")
        file_menu.add_separator()
        file_menu.add_command(label="Exit", command=self.root.quit, accelerator="Alt+F4")
        menubar.add_cascade(label="File", menu=file_menu)
        scan_menu = tk.Menu(menubar, tearoff=0)
        scan_menu.add_command(label="Start Scan", command=self._on_scan, accelerator="F5")
        scan_menu.add_command(label="Clear Results", command=self._on_clear, accelerator="Ctrl+N")
        menubar.add_cascade(label="Scan", menu=scan_menu)
        help_menu = tk.Menu(menubar, tearoff=0)
        help_menu.add_command(label="About", command=self._on_about)
        menubar.add_cascade(label="Help", menu=help_menu)
        self.root.config(menu=menubar)
        self.root.bind("<F5>", lambda e: self._on_scan())
        self.root.bind("<Control-e>", lambda e: self._on_export_json())
        self.root.bind("<Control-n>", lambda e: self._on_clear())

    def _build_ui(self):
        main = ttk.Frame(self.root, padding=12)
        main.pack(fill=tk.BOTH, expand=True)
        self._build_input_area(main)
        self._build_summary_area(main)
        self._build_filter_area(main)
        self._build_results_area(main)
        self._build_status_bar()

    def _build_input_area(self, parent):
        frame = ttk.LabelFrame(parent, text="Target", padding=8)
        frame.pack(fill=tk.X, pady=(0, 6))
        self._url_var = tk.StringVar(value="https://example.com")
        entry = ttk.Entry(frame, textvariable=self._url_var, font=("Consolas", 10))
        entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8))
        self._scan_btn = ttk.Button(frame, text="Start Scan", command=self._on_scan, width=14)
        self._scan_btn.pack(side=tk.RIGHT)
        self._progress = ttk.Progressbar(parent, mode="indeterminate", length=200)
        self._progress_lbl = ttk.Label(parent, text="", font=("Segoe UI", 8))

    def _build_summary_area(self, parent):
        frame = ttk.LabelFrame(parent, text="Summary", padding=4)
        frame.pack(fill=tk.X, pady=(0, 6))
        self._severity_bar = SeverityBar(frame)
        self._severity_bar.pack(fill=tk.X, pady=2)
        info_frame = ttk.Frame(frame)
        info_frame.pack(fill=tk.X, pady=(2, 0))
        self._total_lbl = ttk.Label(info_frame, text="Total Findings: 0 | Filtered: 0",
                                     font=("Segoe UI", 10, "bold"))
        self._total_lbl.pack(side=tk.LEFT)
        self._scan_info_lbl = ttk.Label(info_frame, text="", font=("Segoe UI", 8))
        self._scan_info_lbl.pack(side=tk.RIGHT)

    def _build_filter_area(self, parent):
        frame = ttk.LabelFrame(parent, text="Filters", padding=6)
        frame.pack(fill=tk.X, pady=(0, 6))

        inner = ttk.Frame(frame)
        inner.pack(fill=tk.X)

        # Severity filter
        ttk.Label(inner, text="Severity:", font=("Segoe UI", 8, "bold")).pack(side=tk.LEFT, padx=(0, 4))
        self._sev_filter = ttk.Combobox(inner, values=["All", "Critical", "High", "Medium", "Low", "Info"],
                                         width=10, state="readonly")
        self._sev_filter.current(0)
        self._sev_filter.pack(side=tk.LEFT, padx=(0, 12))
        self._sev_filter.bind("<<ComboboxSelected>>", lambda e: self._apply_filters())

        # Confidence filter
        ttk.Label(inner, text="Confidence:", font=("Segoe UI", 8, "bold")).pack(side=tk.LEFT, padx=(0, 4))
        self._conf_filter = ttk.Combobox(inner, values=["All", "confirmed_exploitable", "potentially_exploitable", "insecure_config"],
                                          width=22, state="readonly")
        self._conf_filter.current(0)
        self._conf_filter.pack(side=tk.LEFT, padx=(0, 12))
        self._conf_filter.bind("<<ComboboxSelected>>", lambda e: self._apply_filters())

        # Framework filter
        ttk.Label(inner, text="Framework:", font=("Segoe UI", 8, "bold")).pack(side=tk.LEFT, padx=(0, 4))
        self._fw_filter = ttk.Combobox(inner, values=["All"], width=14, state="readonly")
        self._fw_filter.current(0)
        self._fw_filter.pack(side=tk.LEFT, padx=(0, 12))
        self._fw_filter.bind("<<ComboboxSelected>>", lambda e: self._apply_filters())

        # Type search
        ttk.Label(inner, text="Type:", font=("Segoe UI", 8, "bold")).pack(side=tk.LEFT, padx=(0, 4))
        self._type_var = tk.StringVar()
        self._type_var.trace_add("write", lambda *a: self._apply_filters())
        ttk.Entry(inner, textvariable=self._type_var, width=18).pack(side=tk.LEFT, padx=(0, 12))

        # URL search
        ttk.Label(inner, text="URL:", font=("Segoe UI", 8, "bold")).pack(side=tk.LEFT, padx=(0, 4))
        self._url_filter_var = tk.StringVar()
        self._url_filter_var.trace_add("write", lambda *a: self._apply_filters())
        ttk.Entry(inner, textvariable=self._url_filter_var, width=25).pack(side=tk.LEFT, padx=(0, 12))

        ttk.Button(inner, text="Clear Filters", command=self._clear_filters, width=10).pack(side=tk.RIGHT)

    def _clear_filters(self):
        self._sev_filter.current(0)
        self._conf_filter.current(0)
        if self._fw_filter["values"] and len(self._fw_filter["values"]) > 0:
            self._fw_filter.current(0)
        self._type_var.set("")
        self._url_filter_var.set("")
        self._apply_filters()

    def _build_results_area(self, parent):
        frame = ttk.LabelFrame(parent, text="Findings", padding=4)
        frame.pack(fill=tk.BOTH, expand=True)

        columns = ("severity", "confidence", "type", "framework", "url", "auth", "cwe", "cvss")
        self._tree = ttk.Treeview(frame, columns=columns, show="headings", selectmode="browse")

        headings = [
            ("severity", "Sev", 50), ("confidence", "Confidence", 125),
            ("type", "Type", 180), ("framework", "FW", 80),
            ("url", "URL", 400), ("auth", "Auth", 45),
            ("cwe", "CWE", 65), ("cvss", "CVSS", 50),
        ]
        for col, text, width in headings:
            self._tree.heading(col, text=text, command=lambda c=col: self._sort_by_column(c))
            self._tree.column(col, width=width, minwidth=40)

        self._tree.tag_configure("critical", background="#FCE4EC")
        self._tree.tag_configure("high", background="#FFF3E0")
        self._tree.tag_configure("medium", background="#FFFDE7")

        vscroll = ttk.Scrollbar(frame, orient=tk.VERTICAL, command=self._tree.yview)
        hscroll = ttk.Scrollbar(frame, orient=tk.HORIZONTAL, command=self._tree.xview)
        self._tree.configure(yscrollcommand=vscroll.set, xscrollcommand=hscroll.set)
        self._tree.grid(row=0, column=0, sticky="nsew")
        vscroll.grid(row=0, column=1, sticky="ns")
        hscroll.grid(row=1, column=0, sticky="ew")
        frame.grid_rowconfigure(0, weight=1)
        frame.grid_columnconfigure(0, weight=1)

        self._tree.bind("<Double-1>", self._on_finding_click)
        self._tree.bind("<Return>", self._on_finding_click)

        btn_frame = ttk.Frame(parent)
        btn_frame.pack(fill=tk.X, pady=(6, 0))
        ttk.Button(btn_frame, text="Export JSON", command=self._on_export_json).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(btn_frame, text="Clear", command=self._on_clear).pack(side=tk.LEFT)

    def _sort_by_column(self, col: str):
        items = [(self._tree.set(k, col), k) for k in self._tree.get_children("")]
        items.sort(key=lambda x: x[0].lower())
        for idx, (_, k) in enumerate(items):
            self._tree.move(k, "", idx)

    def _build_status_bar(self):
        self._status_frame = tk.Frame(self.root, bg="#0078D4" if settings.is_windows else "#333")
        self._status_frame.pack(fill=tk.X, side=tk.BOTTOM)
        self._status_lbl = tk.Label(
            self._status_frame, text="Ready",
            fg="white", bg=self._status_frame["bg"],
            font=("Segoe UI", 9), padx=12, pady=3, anchor=tk.W,
        )
        self._status_lbl.pack(fill=tk.X)

    def _set_status(self, text: str):
        self._status_lbl.config(text=text)
        self.root.update_idletasks()

    def _on_scan(self):
        if self._scanning:
            return
        url = self._url_var.get().strip()
        if not url:
            messagebox.showwarning("CORS Analyzer", "Enter a target URL.", parent=self.root)
            return
        if not url.startswith(("http://", "https://")):
            url = "https://" + url
            self._url_var.set(url)
        self._scanning = True
        self._scan_btn.config(state=tk.DISABLED, text="Scanning...")
        self._progress.pack(fill=tk.X, pady=(0, 0))
        self._progress_lbl.pack()
        self._progress.start()
        self._clear_results()
        self._set_status(f"Scanning {url}...")
        thread = threading.Thread(target=self._run_scan_thread, args=(url,), daemon=True)
        thread.start()

    def _run_scan_thread(self, url: str):
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            findings = loop.run_until_complete(self._scan(url))
        except Exception as e:
            findings = []
            self.root.after(0, self._on_scan_error, str(e))
        finally:
            loop.close()
        self.root.after(0, self._on_scan_complete, findings)

    def _on_scan_error(self, error: str):
        self._scanning = False
        self._scan_btn.config(state=tk.NORMAL, text="Start Scan")
        self._progress.stop()
        self._progress.pack_forget()
        self._progress_lbl.pack_forget()
        self._set_status(f"Error: {error}")
        messagebox.showerror("Scan Error", f"Failed to scan target:\n{error}", parent=self.root)

    async def _scan(self, url: str) -> list[Finding]:
        client = HttpxClient(timeout=30)
        analyzer = CorsAnalyzer()
        all_findings: list[Finding] = []
        test_origins = generate_test_origins(url)

        self.root.after(0, self._set_status, f"Testing {len(test_origins)} origins...")

        sem = asyncio.Semaphore(50)

        async def _test_one(item: dict) -> list[Finding]:
            async with sem:
                origin = item["origin"]
                origin_type = item["type"]
                method = item.get("method", "GET")
                try:
                    headers = {"Origin": origin}
                    if method == "OPTIONS":
                        headers["Access-Control-Request-Method"] = "DELETE"
                        headers["Access-Control-Request-Headers"] = "Content-Type, Authorization"
                        resp = await client.options(url, headers=headers)
                    else:
                        resp = await client.request(method, url, headers=headers)
                    resp_findings = analyzer.analyze(
                        url=url, request_headers=headers,
                        response_headers=dict(resp.headers), method=method,
                        origin_type=origin_type,
                    )
                    for rf in resp_findings:
                        rf.evidence = f"origin:{origin}"
                    return resp_findings
                except Exception:
                    return []

        tasks = [_test_one(item) for item in test_origins]
        for coro in asyncio.as_completed(tasks):
            all_findings.extend(await coro)
        # Redirect CORS test
        try:
            resp = await client.request("OPTIONS", url, headers={"Origin": "https://evil.com"}, follow_redirects=False)
            if analyzer.check_redirect_cors(resp.status_code, dict(resp.headers)):
                rf = analyzer.analyze(
                    url=url, request_headers={"Origin": "https://evil.com"},
                    response_headers=dict(resp.headers),
                    method="OPTIONS", origin_type="REDIRECT",
                )
                for f in rf:
                    f.type = "REDIRECT_CORS_BYPASS"
                    f.evidence = f"status:{resp.status_code}"
                all_findings.extend(rf)
        except Exception:
            pass

        # Proxy header test
        for proxy_hdr in ["X-Forwarded-Host", "Forwarded", "X-Original-URL", "X-Rewrite-URL"]:
            try:
                headers = {"Origin": "https://evil.com", proxy_hdr: "evil.com"}
                resp = await client.request("GET", url, headers=headers)
                acao = resp.headers.get("access-control-allow-origin", "")
                if acao:
                    pf = analyzer.analyze(
                        url=url, request_headers=headers,
                        response_headers=dict(resp.headers),
                        method="GET", origin_type="PROXY_HEADER",
                    )
                    if pf:
                        for f in pf:
                            f.evidence = f"proxy_header:{proxy_hdr}"
                        all_findings.extend(pf)
            except Exception:
                continue

        # JSONP callback test
        try:
            sep = "&" if "?" in url else "?"
            callback_url = f"{url}{sep}callback=test"
            resp = await client.request("GET", callback_url, timeout=10)
            ct = resp.headers.get("content-type", "")
            if "javascript" in ct or "json" in ct or "text" in ct:
                if analyzer.check_jsonp(getattr(resp, 'text', '') or str(resp.content, 'utf-8', errors='replace')):
                    jf = Finding(
                        type="JSONP_ENDPOINT",
                        severity=Severity.MEDIUM,
                        cvss_score=5.3, cwe_id="CWE-346",
                        url=callback_url, method="GET",
                        evidence="callback=test parameter accepted",
                    )
                    all_findings.append(jf)
        except Exception:
            pass

        await client.close()
        return all_findings

    def _on_scan_complete(self, findings: list[Finding]):
        self._scanning = False
        self._scan_btn.config(state=tk.NORMAL, text="Start Scan")
        self._progress.stop()
        self._progress.pack_forget()
        self._progress_lbl.pack_forget()
        # Deduplicate: one finding per (policy_hash, type)
        seen: set[tuple[str, str]] = set()
        deduped = []
        for f in findings:
            # Use .value (plain string) instead of str(f.type), which returns
            # the enum repr "FindingType.X" under Python 3.11+ and would
            # collide with the GUI dedup keys computed elsewhere via .value.
            key = (f.policy_hash, f.type.value if hasattr(f.type, "value") else str(f.type))
            if key not in seen:
                seen.add(key)
                deduped.append(f)
        self._findings = deduped
        # Populate framework filter options
        fws = sorted({f.framework for f in deduped if f.framework})
        self._fw_filter["values"] = ["All"] + fws
        self._fw_filter.current(0)
        self._apply_filters()
        plural = "s" if len(deduped) != 1 else ""
        self._set_status(f"Scan complete - {len(findings)} raw, {len(deduped)} unique finding{plural}")

    def _apply_filters(self):
        sev_filter = self._sev_filter.get().lower()
        conf_filter = self._conf_filter.get()
        fw_filter = self._fw_filter.get()
        type_text = self._type_var.get().lower()
        url_text = self._url_filter_var.get().lower()

        self._filtered = []
        for f in self._findings:
            s = f.severity.value if hasattr(f.severity, "value") else str(f.severity)
            c = f.confidence.value if hasattr(f.confidence, "value") else str(f.confidence) if f.confidence else ""
            fw = f.framework or ""
            # Use .value (plain string "ORIGIN_REFLECTION") instead of
            # str(f.type), which returns "FindingType.ORIGIN_REFLECTION"
            # under Python 3.11+ and would defeat substring/Type filtering.
            ft = f.type.value if hasattr(f.type, "value") else str(f.type)
            u = f.url.lower()

            if sev_filter != "all" and s != sev_filter:
                continue
            if conf_filter != "All" and c != conf_filter:
                continue
            if fw_filter != "All" and fw != fw_filter:
                continue
            if type_text and type_text not in ft.lower():
                continue
            if url_text and url_text not in u:
                continue
            self._filtered.append(f)

        self._populate_results(self._filtered)

    def _populate_results(self, findings: list[Finding]):
        self._tree.delete(*self._tree.get_children())
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}

        for f in findings:
            sev = f.severity.value if hasattr(f.severity, "value") else str(f.severity)
            ftype = f.type.value if hasattr(f.type, "value") else str(f.type)
            conf = f.confidence.value if hasattr(f.confidence, "value") else str(f.confidence) if f.confidence else ""
            fw = f.framework or ""
            auth = "Y" if f.has_auth else ""
            tags = []
            if sev == "critical":
                tags = ("critical",)
            elif sev == "high":
                tags = ("high",)
            elif sev == "medium":
                tags = ("medium",)

            self._tree.insert("", tk.END, values=(
                sev.upper(), conf, ftype, fw, f.url, auth, f.cwe_id, f.cvss_score,
            ), tags=tags)
            if sev in counts:
                counts[sev] += 1

        self._severity_bar.update(counts)
        total = len(findings)
        total_all = len(self._findings)
        label = f"Total Findings: {total_all}"
        if total != total_all:
            label += f" | Filtered: {total}"
        self._total_lbl.config(text=label)
        self._scan_info_lbl.config(text=f"Scanned: {self._url_var.get()}")

    def _on_finding_click(self, event):
        item = self._tree.selection()
        if not item:
            return
        values = self._tree.item(item[0], "values")
        if not values:
            return
        sev, conf, ftype, fw, url, auth, cwe, cvss = values
        for f in self._filtered:
            ftype_val = f.type.value if hasattr(f.type, "value") else str(f.type)
            if f.url == url and ftype_val == ftype:
                FindingDialog(self.root, f)
                break

    def _on_export_json(self):
        if not self._filtered:
            messagebox.showinfo("CORS Analyzer", "No findings to export.", parent=self.root)
            return
        filepath = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")],
            parent=self.root,
        )
        if not filepath:
            return
        data = [{
            # Use .value (plain string) so consumers (CLI report, re-import)
            # see "ORIGIN_REFLECTION" not "FindingType.ORIGIN_REFLECTION".
            "type": f.type.value if hasattr(f.type, "value") else str(f.type),
            "severity": f.severity.value if hasattr(f.severity, "value") else str(f.severity),
            "confidence": f.confidence.value if hasattr(f.confidence, "value") else str(f.confidence) if f.confidence else "",
            "title": f.title,
            "description": f.description,
            "evidence": f.evidence,
            "cvss_score": f.cvss_score,
            "cwe_id": f.cwe_id,
            "url": f.url,
            "method": f.method,
            "framework": f.framework,
            "has_auth": f.has_auth,
            "auth_type": f.auth_type,
            "policy_hash": f.policy_hash,
            "remediation": f.remediation,
        } for f in self._filtered]
        Path(filepath).write_text(json.dumps(data, indent=2), encoding="utf-8")
        self._set_status(f"Exported to {filepath}")
        messagebox.showinfo("CORS Analyzer", f"Results exported.\n{filepath}", parent=self.root)

    def _clear_results(self):
        self._findings = []
        self._filtered = []
        self._tree.delete(*self._tree.get_children())
        self._severity_bar.update({"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0})
        self._total_lbl.config(text="Total Findings: 0 | Filtered: 0")
        self._scan_info_lbl.config(text="")
        self._set_status("Cleared")

    def _on_clear(self):
        self._clear_results()

    def _on_about(self):
        messagebox.showinfo("About CORS Analyzer",
            f"CORS Analyzer v{settings.version}\n\n"
            "Automated CORS vulnerability scanner\n"
            "Scans web endpoints for misconfigured\n"
            "Cross-Origin Resource Sharing policies.\n\n"
            f"Platform: {settings.platform_name}")


def run_gui():
    root = tk.Tk()
    app = CorsAnalyzerGUI(root)
    root.mainloop()
