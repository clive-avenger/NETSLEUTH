# netsleuth_gui_full.py
import sqlite3
import time
import threading
import csv
from datetime import datetime
from queue import Queue, Empty
from collections import defaultdict
from scapy.all import AsyncSniffer, IP, TCP
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

# -----------------------------
# CONFIGURATION
# -----------------------------
DB_PATH = "netsleuth_logs.db"
DEFAULT_INTERFACE = None  # e.g., "Wi-Fi" or "Ethernet" or None for default
SYN_THRESHOLD = 5         # number of SYNs before flag
METRICS_REFRESH_MS = 1000 # GUI metrics update interval

# -----------------------------
# THREAD-SAFE QUEUES
# -----------------------------
db_queue = Queue()
gui_queue = Queue()
alert_queue = Queue()

# -----------------------------
# GLOBAL STATE & LOCKS
# -----------------------------
syn_counts = defaultdict(int)
syn_lock = threading.Lock()
stats_lock = threading.Lock()
stats = {
    "total_packets": 0,
    "suspicious_packets": 0,
    "packets_last_sec": 0,
    "pps_counter": 0
}

sniffer_obj = None
sniffer_lock = threading.Lock()
sniffer_running = False
sniffer_paused = False

# -----------------------------
# DATABASE WRITER THREAD
# -----------------------------
def db_writer():
    """Continuously consume db_queue and insert records into SQLite."""
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    cursor = conn.cursor()
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS packets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT,
        src_ip TEXT,
        dst_ip TEXT,
        proto TEXT,
        flag TEXT,
        severity TEXT
    )
    """)
    conn.commit()

    while True:
        try:
            record = db_queue.get()
            if record is None:  # Shutdown sentinel
                break
            cursor.execute(
                "INSERT INTO packets (timestamp, src_ip, dst_ip, proto, flag, severity) VALUES (?, ?, ?, ?, ?, ?)",
                (record["timestamp"], record["src_ip"], record["dst_ip"], record["proto"], record["flag"], record["severity"])
            )
            conn.commit()
        except Exception as e:
            print("[DB ERROR]", e)
    conn.close()

# start DB writer thread
db_thread = threading.Thread(target=db_writer, daemon=True)
db_thread.start()

# -----------------------------
# ANOMALY DETECTION
# -----------------------------
def classify_anomaly(pkt):
    """Return (flag_text, severity)"""
    try:
        if pkt.haslayer(TCP):
            flags = pkt[TCP].flags
            # SYN: 0x02 -> "S"
            # We'll use scapy representation; check if SYN bit present
            # Scapy sometimes yields flags as int or string; handle both
            syn_set = False
            try:
                # flags may be string like 'S' or integer
                syn_set = (str(flags) == "S") or (int(flags) & 0x02 != 0)
            except Exception:
                syn_set = ('S' in str(flags))

            if syn_set and pkt.haslayer(IP):
                src = pkt[IP].src
                with syn_lock:
                    syn_counts[src] += 1
                    count = syn_counts[src]
                if count > SYN_THRESHOLD * 3:
                    return ("Possible SYN Flood", "HIGH")
                if count > SYN_THRESHOLD:
                    return ("Possible SYN Scan", "MEDIUM")
                return ("Suspicious SYN activity", "LOW")
    except Exception:
        pass
    return ("Normal", "NORMAL")

# -----------------------------
# PACKET HANDLER (called by sniffer)
# -----------------------------
def packet_handler(pkt):
    global stats
    if not pkt.haslayer(IP):
        return

    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    src = pkt[IP].src
    dst = pkt[IP].dst
    proto = pkt.lastlayer().name if pkt.lastlayer() is not None else pkt.summary()

    flag_text, severity = classify_anomaly(pkt)

    # Update stats
    with stats_lock:
        stats["total_packets"] += 1
        stats["pps_counter"] += 1
        if severity != "NORMAL":
            stats["suspicious_packets"] += 1

    record = {
        "timestamp": ts,
        "src_ip": src,
        "dst_ip": dst,
        "proto": proto,
        "flag": flag_text,
        "severity": severity
    }

    # Enqueue for DB write and GUI update
    db_queue.put(record)
    gui_queue.put(record)
    if severity != "NORMAL":
        alert_queue.put(record)

# -----------------------------
# SNIFFER CONTROL
# -----------------------------
def start_sniffer(interface=None, filter_proto=None):
    """Start AsyncSniffer; filter_proto=None| 'tcp'|'udp'|'icmp' """
    global sniffer_obj, sniffer_running, sniffer_paused
    with sniffer_lock:
        if sniffer_running:
            return False, "Sniffer already running"
        # Build BPF filter for scapy/sniff if needed
        bpf = None
        if filter_proto:
            proto = filter_proto.lower()
            if proto in ("tcp", "udp", "icmp"):
                bpf = proto
        try:
            sniffer = AsyncSniffer(iface=interface, prn=packet_handler, store=False, filter=bpf)
            sniffer.start()
            sniffer_obj = sniffer
            sniffer_running = True
            sniffer_paused = False
            return True, "Sniffer started"
        except Exception as e:
            return False, f"Failed to start sniffer: {e}"

def stop_sniffer():
    global sniffer_obj, sniffer_running, sniffer_paused
    with sniffer_lock:
        if not sniffer_running or sniffer_obj is None:
            return False, "Sniffer is not running"
        try:
            sniffer_obj.stop()
        except Exception as e:
            print("[Sniffer stop error]", e)
        sniffer_obj = None
        sniffer_running = False
        sniffer_paused = False
        return True, "Sniffer stopped"

def pause_sniffer():
    global sniffer_obj, sniffer_running, sniffer_paused
    with sniffer_lock:
        if not sniffer_running or sniffer_obj is None:
            return False, "Sniffer not running"
        try:
            sniffer_obj.stop()
            sniffer_paused = True
            sniffer_running = False
            return True, "Sniffer paused"
        except Exception as e:
            return False, f"Failed to pause sniffer: {e}"

def resume_sniffer(interface=None, filter_proto=None):
    return start_sniffer(interface=interface, filter_proto=filter_proto)

# -----------------------------
# GUI
# -----------------------------
class NetSleuthGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("NetSleuth - Intelligent Packet Sniffer")
        self.root.geometry("1000x600")
        # Top metrics frame
        self.metrics_frame = ttk.Frame(root, padding=6)
        self.metrics_frame.pack(side=tk.TOP, fill=tk.X)

        self.total_label = ttk.Label(self.metrics_frame, text="Total Packets: 0", width=20)
        self.suspicious_label = ttk.Label(self.metrics_frame, text="Suspicious: 0", width=20)
        self.pps_label = ttk.Label(self.metrics_frame, text="Packets/sec: 0", width=20)
        self.top_src_label = ttk.Label(self.metrics_frame, text="Top Source: -", width=40)

        self.total_label.pack(side=tk.LEFT, padx=5)
        self.suspicious_label.pack(side=tk.LEFT, padx=5)
        self.pps_label.pack(side=tk.LEFT, padx=5)
        self.top_src_label.pack(side=tk.LEFT, padx=5)

        # Controls row (under metrics)
        ctrl_frame = ttk.Frame(root, padding=4)
        ctrl_frame.pack(side=tk.TOP, fill=tk.X)

        ttk.Label(ctrl_frame, text="Interface:").pack(side=tk.LEFT, padx=4)
        self.iface_var = tk.StringVar(value="" if DEFAULT_INTERFACE is None else DEFAULT_INTERFACE)
        self.iface_entry = ttk.Entry(ctrl_frame, textvariable=self.iface_var, width=16)
        self.iface_entry.pack(side=tk.LEFT, padx=2)

        ttk.Label(ctrl_frame, text="Protocol:").pack(side=tk.LEFT, padx=4)
        self.proto_var = tk.StringVar(value="all")
        self.proto_combo = ttk.Combobox(ctrl_frame, textvariable=self.proto_var, values=["all", "tcp", "udp", "icmp"], width=8, state="readonly")
        self.proto_combo.pack(side=tk.LEFT, padx=2)

        ttk.Label(ctrl_frame, text="Search:").pack(side=tk.LEFT, padx=4)
        self.search_var = tk.StringVar()
        self.search_entry = ttk.Entry(ctrl_frame, textvariable=self.search_var, width=20)
        self.search_entry.pack(side=tk.LEFT, padx=2)
        self.search_entry.bind("<KeyRelease>", lambda e: self.apply_filters())

        self.suspicious_only_var = tk.BooleanVar(value=False)
        self.suspicious_check = ttk.Checkbutton(ctrl_frame, text="Show Suspicious Only", variable=self.suspicious_only_var, command=self.apply_filters)
        self.suspicious_check.pack(side=tk.LEFT, padx=6)

        # Start/Pause/Stop/Export Buttons
        btn_frame = ttk.Frame(root)
        btn_frame.pack(side=tk.TOP, fill=tk.X, pady=4)

        self.start_btn = ttk.Button(btn_frame, text="Start Capture", command=self.on_start)
        self.pause_btn = ttk.Button(btn_frame, text="Pause", command=self.on_pause)
        self.resume_btn = ttk.Button(btn_frame, text="Resume", command=self.on_resume)
        self.stop_btn = ttk.Button(btn_frame, text="Stop", command=self.on_stop)
        self.export_btn = ttk.Button(btn_frame, text="Export CSV", command=self.on_export)

        self.start_btn.pack(side=tk.LEFT, padx=4)
        self.pause_btn.pack(side=tk.LEFT, padx=4)
        self.resume_btn.pack(side=tk.LEFT, padx=4)
        self.stop_btn.pack(side=tk.LEFT, padx=4)
        self.export_btn.pack(side=tk.RIGHT, padx=4)

        # Center table
        table_frame = ttk.Frame(root)
        table_frame.pack(side=tk.TOP, fill=tk.BOTH, expand=True, padx=6, pady=6)

        columns = ("timestamp", "src_ip", "dst_ip", "proto", "flag", "severity")
        self.tree = ttk.Treeview(table_frame, columns=columns, show="headings")
        for col in columns:
            self.tree.heading(col, text=col.capitalize())
            self.tree.column(col, width=140, anchor="center")
        vsb = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        vsb.pack(side=tk.RIGHT, fill=tk.Y)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        # Bottom alert bar
        alert_frame = ttk.LabelFrame(root, text="Alerts", padding=6)
        alert_frame.pack(side=tk.BOTTOM, fill=tk.X, padx=6, pady=6)
        self.alert_list = tk.Listbox(alert_frame, height=6)
        self.alert_list.pack(side=tk.LEFT, fill=tk.X, expand=True)
        alert_vsb = ttk.Scrollbar(alert_frame, orient="vertical", command=self.alert_list.yview)
        self.alert_list.configure(yscrollcommand=alert_vsb.set)
        alert_vsb.pack(side=tk.RIGHT, fill=tk.Y)

        # Internal data buffer for filtering
        self.records = []  # list of dicts
        self.ip_counts = defaultdict(int)

        # Start periodic GUI update
        self.root.after(METRICS_REFRESH_MS, self.gui_refresh)

    # -----------------------------
    # GUI ACTIONS
    # -----------------------------
    def on_start(self):
        interface = self.iface_var.get().strip() or None
        proto = self.proto_var.get()
        if proto == "all":
            proto = None
        ok, msg = start_sniffer(interface=interface, filter_proto=proto)
        if not ok:
            messagebox.showerror("Start Failed", msg)
        else:
            messagebox.showinfo("Sniffer", "Capture started")

    def on_pause(self):
        ok, msg = pause_sniffer()
        if not ok:
            messagebox.showerror("Pause Failed", msg)
        else:
            messagebox.showinfo("Sniffer", "Capture paused")

    def on_resume(self):
        interface = self.iface_var.get().strip() or None
        proto = self.proto_var.get()
        if proto == "all":
            proto = None
        ok, msg = resume_sniffer(interface=interface, filter_proto=proto)
        if not ok:
            messagebox.showerror("Resume Failed", msg)
        else:
            messagebox.showinfo("Sniffer", "Capture resumed")

    def on_stop(self):
        ok, msg = stop_sniffer()
        if not ok:
            messagebox.showerror("Stop Failed", msg)
        else:
            messagebox.showinfo("Sniffer", "Capture stopped")

    def on_export(self):
        # export currently displayed records
        try:
            path = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV files","*.csv")])
            if not path:
                return
            # apply current filters to records
            filtered = self.get_filtered_records()
            with open(path, "w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerow(["timestamp","src_ip","dst_ip","proto","flag","severity"])
                for r in filtered:
                    writer.writerow([r["timestamp"], r["src_ip"], r["dst_ip"], r["proto"], r["flag"], r["severity"]])
            messagebox.showinfo("Export", f"Exported {len(filtered)} records to {path}")
        except Exception as e:
            messagebox.showerror("Export Error", str(e))

    # -----------------------------
    # FILTERS & SEARCH
    # -----------------------------
    def apply_filters(self):
        # Re-render table based on search and 'suspicious only'
        self.tree.delete(*self.tree.get_children())
        filtered = self.get_filtered_records()
        for r in filtered:
            self.tree.insert("", "end", values=(r["timestamp"], r["src_ip"], r["dst_ip"], r["proto"], r["flag"], r["severity"]))
            # color-coding by severity
            if r["severity"] == "HIGH":
                self.tree.item(self.tree.get_children()[-1], tags=("high",))
            elif r["severity"] == "MEDIUM":
                self.tree.item(self.tree.get_children()[-1], tags=("medium",))
            elif r["severity"] == "LOW":
                self.tree.item(self.tree.get_children()[-1], tags=("low",))
        self.tree.tag_configure("high", background="#ffcccc")
        self.tree.tag_configure("medium", background="#fff2cc")
        self.tree.tag_configure("low", background="#e6ffcc")

    def get_filtered_records(self):
        q = self.search_var.get().strip().lower()
        prot_filter = self.proto_var.get()
        suspicious_only = self.suspicious_only_var.get()

        res = []
        for r in self.records:
            if suspicious_only and r["severity"] == "NORMAL":
                continue
            if prot_filter != "all":
                if prot_filter and prot_filter.lower() not in r["proto"].lower():
                    continue
            if q:
                # match in any field
                if q not in r["src_ip"].lower() and q not in r["dst_ip"].lower() and q not in r["proto"].lower() and q not in r["flag"].lower():
                    continue
            res.append(r)
        return res

    # -----------------------------
    # GUI REFRESH LOOP
    # -----------------------------
    def gui_refresh(self):
        # Drain gui_queue
        updated = False
        while True:
            try:
                rec = gui_queue.get(block=False)
                self.records.append(rec)
                # update ip counts
                self.ip_counts[rec["src_ip"]] += 1
                # If suspicious, add to alert list
                if rec["severity"] != "NORMAL":
                    alert_text = f"[{rec['severity']}] {rec['timestamp']} {rec['src_ip']} -> {rec['dst_ip']} | {rec['flag']}"
                    self.alert_list.insert(0, alert_text)
                    # limit alerts
                    if self.alert_list.size() > 200:
                        self.alert_list.delete(200, tk.END)
                updated = True
            except Empty:
                break

        if updated:
            self.apply_filters()

        # Update metrics
        with stats_lock:
            total = stats["total_packets"]
            suspicious = stats["suspicious_packets"]
            pps = stats["pps_counter"]
            # reset pps counter
            stats["packets_last_sec"] = pps
            stats["pps_counter"] = 0

        self.total_label.config(text=f"Total Packets: {total}")
        self.suspicious_label.config(text=f"Suspicious: {suspicious}")
        self.pps_label.config(text=f"Packets/sec: {pps}")

        # top source
        top_src = "-"
        if self.ip_counts:
            top_src = max(self.ip_counts.items(), key=lambda x: x[1])[0]
        self.top_src_label.config(text=f"Top Source: {top_src}")

        # schedule next refresh
        self.root.after(METRICS_REFRESH_MS, self.gui_refresh)

# -----------------------------
# ENTRYPOINT
# -----------------------------
def main():
    root = tk.Tk()
    app = NetSleuthGUI(root)
    root.mainloop()

    # On GUI exit, shut down db thread cleanly
    db_queue.put(None)
    db_thread.join(timeout=2)

if __name__ == "__main__":
    main()
