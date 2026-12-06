# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Domain Intelligence Checker contributors
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU General Public License version 3 only. See LICENSE.

import csv
import json
import os
import queue
import re
import threading
import time
import tkinter as tk
from concurrent.futures import ThreadPoolExecutor, as_completed
from tkinter import filedialog, messagebox, ttk
from urllib.parse import quote

import requests

try:
    import dns.resolver
except ImportError:
    dns = None

try:
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill
    from openpyxl.utils import get_column_letter
except ImportError:
    Workbook = None


APP_NAME = "Domain Intelligence Checker"
USER_AGENT = "DomainIntelligenceChecker/0.2.0 (bulk domain research tool)"
TIMEOUT = 15
MAX_WORKERS = 3
RDAP_MIN_INTERVAL_SECONDS = 2.0
RDAP_MAX_RETRIES = 3
RDAP_BACKOFF_BASE_SECONDS = 3
CACHE_TTL_SECONDS = 7 * 24 * 60 * 60
CACHE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rdap_cache.json")
_rdap_rate_lock = threading.Lock()
_rdap_next_request_at = 0.0
_cache_lock = threading.Lock()
_rdap_cache = {}

COLUMNS = [
    "Domain", "WHOIS/RDAP Status", "Registrar", "Created", "Expires",
    "Updated", "Domain Status", "Nameservers", "Registrant Organization",
    "IP Addresses", "Hosting / Network Organization", "ASN",
    "IP Country", "Reverse DNS", "Hosting Lookup Status", "Checked At"
]


def clean_domain(value):
    value = value.strip().lower()
    if not value or value.startswith("#"):
        return None
    value = re.sub(r"^https?://", "", value)
    value = value.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    value = value.split(":", 1)[0].strip(".")
    if value.startswith("www."):
        value = value[4:]
    if len(value) > 253 or "." not in value:
        return None
    labels = value.split(".")
    if any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x) for x in labels):
        return None
    return value


def load_rdap_cache():
    """Load successful domain RDAP responses from the local cache."""
    global _rdap_cache
    try:
        with open(CACHE_FILE, "r", encoding="utf-8") as cache_file:
            data = json.load(cache_file)
        if isinstance(data, dict):
            _rdap_cache = data
    except (OSError, ValueError):
        _rdap_cache = {}


def save_rdap_cache():
    """Write cache atomically so an interrupted run does not corrupt it."""
    temp_file = CACHE_FILE + ".tmp"
    try:
        with open(temp_file, "w", encoding="utf-8") as cache_file:
            json.dump(_rdap_cache, cache_file, ensure_ascii=False)
        os.replace(temp_file, CACHE_FILE)
    except OSError:
        try:
            if os.path.exists(temp_file):
                os.remove(temp_file)
        except OSError:
            pass


def cached_domain_rdap(domain):
    with _cache_lock:
        item = _rdap_cache.get(domain)
        if not isinstance(item, dict):
            return None
        if time.time() - float(item.get("saved_at", 0)) > CACHE_TTL_SECONDS:
            _rdap_cache.pop(domain, None)
            save_rdap_cache()
            return None
        data = item.get("data")
        return data if isinstance(data, dict) else None


def cache_domain_rdap(domain, data):
    with _cache_lock:
        _rdap_cache[domain] = {"saved_at": time.time(), "data": data}
        save_rdap_cache()


def rdap_get_json(url):
    """Rate-limited RDAP request with Retry-After and exponential backoff."""
    global _rdap_next_request_at
    last_error = None
    for attempt in range(RDAP_MAX_RETRIES + 1):
        with _rdap_rate_lock:
            wait_for_slot = _rdap_next_request_at - time.monotonic()
            if wait_for_slot > 0:
                time.sleep(wait_for_slot)
            _rdap_next_request_at = time.monotonic() + RDAP_MIN_INTERVAL_SECONDS

        try:
            response = requests.get(
                url, timeout=TIMEOUT,
                headers={"User-Agent": USER_AGENT,
                         "Accept": "application/rdap+json, application/json"}
            )
            if response.status_code == 429 or response.status_code >= 500:
                if attempt >= RDAP_MAX_RETRIES:
                    response.raise_for_status()
                retry_after = response.headers.get("Retry-After", "")
                try:
                    delay = max(float(retry_after), RDAP_BACKOFF_BASE_SECONDS * (2 ** attempt))
                except (TypeError, ValueError):
                    delay = RDAP_BACKOFF_BASE_SECONDS * (2 ** attempt)
                time.sleep(min(delay, 60))
                continue
            response.raise_for_status()
            return response.json()
        except requests.HTTPError:
            raise
        except (requests.Timeout, requests.ConnectionError, requests.RequestException) as exc:
            last_error = exc
            if attempt >= RDAP_MAX_RETRIES:
                raise
            time.sleep(min(RDAP_BACKOFF_BASE_SECONDS * (2 ** attempt), 60))
    if last_error:
        raise last_error
    raise RuntimeError("RDAP request failed after retries")


def http_get_json(url):
    return rdap_get_json(url)


def event_value(events, action):
    for event in events or []:
        if event.get("eventAction", "").lower() == action:
            return event.get("eventDate", "")
    return ""


def vcard_property(entity, property_name):
    """Read a human-readable property from an RDAP vCard."""
    vcard = (entity or {}).get("vcardArray")
    if not isinstance(vcard, list) or len(vcard) < 2 or not isinstance(vcard[1], list):
        return ""
    for item in vcard[1]:
        if len(item) >= 4 and str(item[0]).lower() == property_name.lower():
            value = item[3]
            if isinstance(value, list):
                value = " ".join(str(part) for part in value if part)
            value = str(value).strip()
            if value:
                return value
    return ""


def vcard_org(entity):
    return vcard_property(entity, "org") or vcard_property(entity, "fn")


def iter_rdap_entities(entities):
    """Walk top-level and nested RDAP entities."""
    for entity in entities or []:
        if not isinstance(entity, dict):
            continue
        yield entity
        yield from iter_rdap_entities(entity.get("entities", []))


def readable_registrar_name(entity):
    # Numeric handles / IANA IDs are identifiers, not registrar company names.
    for key in ("org", "fn"):
        value = vcard_property(entity, key)
        if value and not value.isdigit():
            return value

    for key in ("name", "displayName"):
        value = str(entity.get(key, "") or "").strip()
        if value and not value.isdigit():
            return value

    handle = str(entity.get("handle", "") or "").strip()
    if handle and not handle.isdigit():
        return handle
    return "Not disclosed by RDAP"


def get_domain_rdap(domain):
    # rdap.org follows the current registry RDAP service for the domain.
    data = cached_domain_rdap(domain)
    if data is None:
        data = rdap_get_json(f"https://rdap.org/domain/{quote(domain)}")
        cache_domain_rdap(domain, data)
    registrar = ""
    registrant_org = ""
    statuses = data.get("status", []) or []
    nameservers = sorted({
        n.get("ldhName", "").lower()
        for n in data.get("nameservers", []) or [] if n.get("ldhName")
    })
    for entity in iter_rdap_entities(data.get("entities", []) or []):
        roles = [str(r).lower() for r in entity.get("roles", [])]
        if "registrar" in roles and not registrar:
            registrar = readable_registrar_name(entity)
        if "registrant" in roles and not registrant_org:
            registrant_org = vcard_org(entity)
    return {
        "WHOIS/RDAP Status": "Found",
        "Registrar": registrar,
        "Created": event_value(data.get("events"), "registration"),
        "Expires": event_value(data.get("events"), "expiration"),
        "Updated": event_value(data.get("events"), "last changed"),
        "Domain Status": ", ".join(statuses),
        "Nameservers": ", ".join(nameservers),
        "Registrant Organization": registrant_org,
    }


def resolve_domain(domain):
    if dns is None:
        raise RuntimeError("dnspython is not installed")
    resolver = dns.resolver.Resolver()
    resolver.lifetime = TIMEOUT
    ips = set()
    for record_type in ("A", "AAAA"):
        try:
            answers = resolver.resolve(domain, record_type)
            ips.update(str(answer) for answer in answers)
        except Exception:
            pass
    return sorted(ips)


def reverse_dns(ip):
    if dns is None:
        return ""
    try:
        answer = dns.resolver.resolve_address(ip, lifetime=5)
        return ", ".join(str(x).rstrip(".") for x in answer)
    except Exception:
        return ""


def get_ip_rdap(ip):
    # rdap.org routes IP queries to the responsible RIR RDAP service.
    data = http_get_json(f"https://rdap.org/ip/{quote(ip)}")
    org = data.get("name") or data.get("handle") or ""
    country = data.get("country") or ""
    asn = ""
    # Some RDAP providers expose ASN-related values in remarks/notices.
    text_blob = json.dumps(data)
    match = re.search(r'"(?:autnum|originAS|asn)"\s*:\s*"?(\d+)', text_blob, re.I)
    if match:
        asn = "AS" + match.group(1)
    return org, asn, country


def check_domain(domain):
    result = {column: "" for column in COLUMNS}
    result["Domain"] = domain
    result["Checked At"] = time.strftime("%Y-%m-%d %H:%M:%S")
    try:
        result.update(get_domain_rdap(domain))
    except requests.HTTPError as exc:
        code = exc.response.status_code if exc.response is not None else "HTTP error"
        if code == 429:
            result["WHOIS/RDAP Status"] = f"Rate limited (429) after {RDAP_MAX_RETRIES + 1} attempts"
        else:
            result["WHOIS/RDAP Status"] = f"Not found / unavailable ({code})"
    except Exception as exc:
        result["WHOIS/RDAP Status"] = f"Not verified: {type(exc).__name__}"

    try:
        ips = resolve_domain(domain)
        result["IP Addresses"] = ", ".join(ips)
        if not ips:
            result["Hosting Lookup Status"] = "No A/AAAA records found"
        else:
            # One representative IP is used for the network ownership fields;
            # all resolved addresses remain visible in the IP Addresses column.
            orgs, asns, countries, ptrs = [], [], [], []
            for ip in ips[:3]:
                try:
                    org, asn, country = get_ip_rdap(ip)
                    if org and org not in orgs: orgs.append(org)
                    if asn and asn not in asns: asns.append(asn)
                    if country and country not in countries: countries.append(country)
                except Exception:
                    pass
                ptr = reverse_dns(ip)
                if ptr and ptr not in ptrs: ptrs.append(ptr)
            result["Hosting / Network Organization"] = ", ".join(orgs)
            result["ASN"] = ", ".join(asns)
            result["IP Country"] = ", ".join(countries)
            result["Reverse DNS"] = ", ".join(ptrs)
            result["Hosting Lookup Status"] = "Complete" if orgs else "IP resolved; network details unavailable"
    except Exception as exc:
        result["Hosting Lookup Status"] = f"Not verified: {type(exc).__name__}"
    return result


class App:
    def __init__(self, root):
        self.root = root
        self.root.title(APP_NAME)
        self.root.geometry("1320x720")
        self.root.minsize(980, 560)
        self.rows = {}
        self.messages = queue.Queue()
        self.running = False
        self._build()
        self.root.after(150, self._poll)

    def _build(self):
        outer = ttk.Frame(self.root, padding=12)
        outer.pack(fill="both", expand=True)

        header = ttk.Frame(outer)
        header.pack(fill="x")
        ttk.Label(header, text=APP_NAME, font=("Segoe UI", 18, "bold")).pack(side="left")
        ttk.Label(header, text="Phase 2.0 • RDAP reliability and retry", foreground="#666").pack(side="right")

        controls = ttk.Frame(outer)
        controls.pack(fill="x", pady=(14, 8))
        ttk.Button(controls, text="Import TXT / CSV", command=self.import_file).pack(side="left")
        ttk.Button(controls, text="Add domain", command=self.add_domain).pack(side="left", padx=6)
        self.start_btn = ttk.Button(controls, text="Start checks", command=self.start_checks)
        self.start_btn.pack(side="left", padx=6)
        self.retry_btn = ttk.Button(controls, text="Retry failed", command=self.retry_failed)
        self.retry_btn.pack(side="left", padx=6)
        self.clear_btn = ttk.Button(controls, text="Clear all", command=self.clear_all)
        self.clear_btn.pack(side="left", padx=6)
        ttk.Button(controls, text="Export Excel", command=self.export_excel).pack(side="right")
        ttk.Button(controls, text="Export CSV", command=self.export_csv).pack(side="right", padx=6)

        self.summary = tk.StringVar(value="Import a TXT or CSV file containing one domain per line.")
        ttk.Label(outer, textvariable=self.summary).pack(anchor="w", pady=(0, 8))

        table_frame = ttk.Frame(outer)
        table_frame.pack(fill="both", expand=True)
        self.tree = ttk.Treeview(table_frame, columns=COLUMNS, show="headings")
        widths = {
            "Domain": 170, "WHOIS/RDAP Status": 210, "Registrar": 260, "Created": 125,
            "Expires": 115, "Updated": 115, "Domain Status": 180, "Nameservers": 210,
            "Registrant Organization": 160, "IP Addresses": 150,
            "Hosting / Network Organization": 190, "ASN": 90, "IP Country": 90,
            "Reverse DNS": 160, "Hosting Lookup Status": 190, "Checked At": 145
        }
        for col in COLUMNS:
            self.tree.heading(col, text=col)
            self.tree.column(col, width=widths.get(col, 130), minwidth=80, stretch=False)
        yscroll = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
        xscroll = ttk.Scrollbar(table_frame, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=yscroll.set, xscrollcommand=xscroll.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        yscroll.grid(row=0, column=1, sticky="ns")
        xscroll.grid(row=1, column=0, sticky="ew")
        table_frame.rowconfigure(0, weight=1)
        table_frame.columnconfigure(0, weight=1)

        self.progress = ttk.Progressbar(outer, mode="determinate")
        self.progress.pack(fill="x", pady=(10, 4))
        self.status = tk.StringVar(value="Ready")
        ttk.Label(outer, textvariable=self.status).pack(anchor="w")

    def import_file(self):
        path = filedialog.askopenfilename(
            title="Import domain list",
            filetypes=[("Domain lists", "*.txt *.csv"), ("Text files", "*.txt"), ("CSV files", "*.csv")]
        )
        if not path:
            return
        domains = []
        try:
            with open(path, "r", encoding="utf-8-sig", newline="") as f:
                if path.lower().endswith(".csv"):
                    sample = f.read(4096)
                    f.seek(0)
                    try:
                        dialect = csv.Sniffer().sniff(sample)
                    except csv.Error:
                        dialect = csv.excel
                    reader = csv.reader(f, dialect)
                    for row in reader:
                        for cell in row:
                            domain = clean_domain(cell)
                            if domain: domains.append(domain)
                else:
                    for line in f:
                        domain = clean_domain(line)
                        if domain: domains.append(domain)
        except Exception as exc:
            messagebox.showerror("Import failed", str(exc))
            return
        self.add_domains(domains)
        self.status.set(f"Imported {len(set(domains))} valid domain entries (duplicates removed).")

    def add_domain(self):
        from tkinter.simpledialog import askstring
        value = askstring("Add domain", "Enter a domain name:")
        domain = clean_domain(value or "")
        if not domain:
            if value: messagebox.showwarning("Invalid domain", "Please enter a valid domain name.")
            return
        self.add_domains([domain])

    def add_domains(self, domains):
        added = 0
        for domain in domains:
            if domain not in self.rows:
                self.rows[domain] = {c: "" for c in COLUMNS}
                self.rows[domain]["Domain"] = domain
                self.tree.insert("", "end", iid=domain, values=[self.rows[domain][c] for c in COLUMNS])
                added += 1
        self._update_summary()
        if added:
            self.status.set(f"Added {added} new domain(s).")

    def clear_all(self):
        if self.running:
            messagebox.showwarning(
                "Check in progress",
                "Please wait for the current scan to finish before clearing the domain list."
            )
            return
        if not self.rows:
            self.status.set("The domain list is already empty.")
            return
        confirmed = messagebox.askyesno(
            "Clear all domains",
            "Remove all imported domains and their results from this session?\\n\\n"
            "This does not delete your original TXT/CSV file or any exported reports."
        )
        if not confirmed:
            return

        for item in self.tree.get_children():
            self.tree.delete(item)
        self.rows.clear()
        self.progress.configure(value=0, maximum=1)
        self._update_summary()
        self.status.set("All domains and results cleared. You can import a new list.")

    def start_checks(self):
        if self.running:
            return
        pending = [d for d, r in self.rows.items() if not r["Checked At"]]
        if not pending:
            messagebox.showinfo("Nothing to check", "There are no unchecked domains. Use Retry failed for unsuccessful lookups.")
            return
        self._start_scan(pending, "Checking")

    def retry_failed(self):
        if self.running:
            return
        failed = []
        for domain, row in self.rows.items():
            rdap_status = str(row.get("WHOIS/RDAP Status", ""))
            if not rdap_status or rdap_status == "Found":
                continue
            # A definitive RDAP 404 is not retried; rate limits and transient failures are.
            if "(404)" in rdap_status or "Not found (404)" in rdap_status:
                continue
            failed.append(domain)
        if not failed:
            messagebox.showinfo("No failed lookups", "There are no retryable WHOIS/RDAP failures in the current list.")
            return
        self._start_scan(failed, "Retrying failed lookups for")

    def _start_scan(self, domains, action):
        self.running = True
        self.start_btn.configure(state="disabled")
        self.retry_btn.configure(state="disabled")
        self.clear_btn.configure(state="disabled")
        self.progress.configure(maximum=len(domains), value=0)
        self.status.set(f"{action} {len(domains)} domain(s)... RDAP requests are throttled.")
        threading.Thread(target=self._worker, args=(domains,), daemon=True).start()

    def _worker(self, domains):
        completed = 0
        with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
            futures = {pool.submit(check_domain, d): d for d in domains}
            for future in as_completed(futures):
                domain = futures[future]
                try:
                    row = future.result()
                except Exception as exc:
                    row = {c: "" for c in COLUMNS}
                    row["Domain"] = domain
                    row["WHOIS/RDAP Status"] = f"Not verified: {type(exc).__name__}"
                    row["Hosting Lookup Status"] = "Not verified"
                    row["Checked At"] = time.strftime("%Y-%m-%d %H:%M:%S")
                completed += 1
                self.messages.put(("row", row, completed, len(domains)))
        self.messages.put(("done", completed, len(domains)))

    def _poll(self):
        try:
            while True:
                msg = self.messages.get_nowait()
                if msg[0] == "row":
                    row, done, total = msg[1], msg[2], msg[3]
                    self.rows[row["Domain"]] = row
                    self.tree.item(row["Domain"], values=[row.get(c, "") for c in COLUMNS])
                    self.progress["value"] = done
                    self.status.set(f"Checked {done} of {total} domains...")
                    self._update_summary()
                elif msg[0] == "done":
                    self.running = False
                    self.start_btn.configure(state="normal")
                    self.retry_btn.configure(state="normal")
                    self.clear_btn.configure(state="normal")
                    self.status.set(f"Finished checking {msg[1]} domain(s).")
                    self._update_summary()
        except queue.Empty:
            pass
        self.root.after(150, self._poll)

    def _update_summary(self):
        total = len(self.rows)
        done = sum(1 for r in self.rows.values() if r["Checked At"])
        failed = sum(1 for r in self.rows.values()
                     if r.get("Checked At") and r.get("WHOIS/RDAP Status") != "Found"
                     and "(404)" not in str(r.get("WHOIS/RDAP Status", "")))
        self.summary.set(f"Domains: {total}    Completed: {done}    Pending: {total-done}    Retryable failures: {failed}")

    def export_csv(self):
        if not self.rows:
            messagebox.showinfo("No data", "There are no domains to export.")
            return
        path = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV", "*.csv")])
        if not path: return
        try:
            with open(path, "w", newline="", encoding="utf-8-sig") as f:
                writer = csv.DictWriter(f, fieldnames=COLUMNS)
                writer.writeheader()
                writer.writerows(self.rows.values())
            messagebox.showinfo("Export complete", f"CSV saved to:\n{path}")
        except Exception as exc:
            messagebox.showerror("Export failed", str(exc))

    def export_excel(self):
        if Workbook is None:
            messagebox.showerror("Missing dependency", "Install openpyxl with: pip install openpyxl")
            return
        if not self.rows:
            messagebox.showinfo("No data", "There are no domains to export.")
            return
        path = filedialog.asksaveasfilename(defaultextension=".xlsx", filetypes=[("Excel workbook", "*.xlsx")])
        if not path: return
        try:
            wb = Workbook()
            ws = wb.active
            ws.title = "Domain Results"
            ws.append(COLUMNS)
            for cell in ws[1]:
                cell.font = Font(bold=True, color="FFFFFF")
                cell.fill = PatternFill("solid", fgColor="263746")
            for row in self.rows.values():
                ws.append([row.get(c, "") for c in COLUMNS])
            ws.freeze_panes = "A2"
            ws.auto_filter.ref = ws.dimensions
            for idx, col in enumerate(COLUMNS, start=1):
                width = min(max(len(col) + 2, 14), 34)
                ws.column_dimensions[get_column_letter(idx)].width = width
            wb.save(path)
            messagebox.showinfo("Export complete", f"Excel workbook saved to:\n{path}")
        except Exception as exc:
            messagebox.showerror("Export failed", str(exc))


if __name__ == "__main__":
    root = tk.Tk()
    try:
        ttk.Style().theme_use("vista")
    except tk.TclError:
        pass
    load_rdap_cache()
    App(root)
    root.mainloop()
