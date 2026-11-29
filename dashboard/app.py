# dashboard/app.py
import threading
import time
import datetime
import os
from collections import Counter, deque, defaultdict

import pandas as pd
import plotly.express as px
import streamlit as st
from scapy.all import sniff, conf, IP, TCP, UDP, ICMP, wrpcap

# --- CONFIG ---
IFACE_NAME = "Realtek RTL8852BE WiFi 6 802.11ax PCIe Adapter"
IFACE_FALLBACK = r"\Device\NPF_{82C25ADB-9A0E-41A2-ADC5-F44CCAD4EAFA}"
MAX_ROWS = 500

def _classify(pkt):
    if TCP in pkt: return "TCP"
    if UDP in pkt: return "UDP"
    if ICMP in pkt: return "ICMP"
    return f"OTHER({pkt[IP].proto})"

@st.cache_resource
def start_sniffer():
    packet_log = deque(maxlen=MAX_ROWS)
    # NEW: Store raw Scapy packets for Wireshark
    raw_pcap_buffer = deque(maxlen=MAX_ROWS) 
    
    proto_counter = Counter()
    src_counter = Counter()
    dst_counter = Counter()
    alert_log = deque(maxlen=20)
    lock = threading.Lock()
    
    _port_scan_tracker = defaultdict(set)
    _port_scan_times = defaultdict(float)

    def _handle(pkt):
        if IP not in pkt: return
        now = time.time()
        src_ip = pkt[IP].src
        
        with lock:
            raw_pcap_buffer.append(pkt)

        # Rule 1: Port Scan Detection
        if TCP in pkt:
            dst_port = pkt[TCP].dport
            _port_scan_tracker[src_ip].add(dst_port)
            
            if now - _port_scan_times[src_ip] > 10:
                _port_scan_tracker[src_ip] = {dst_port}
                _port_scan_times[src_ip] = now
                
            if len(_port_scan_tracker[src_ip]) > 15:
                alert_msg = f"🚨 PORT SCAN: {src_ip} hit {len(_port_scan_tracker[src_ip])} ports in 10s!"
                with lock:
                    if not any(alert_msg in a["msg"] for a in alert_log):
                        alert_log.appendleft({"time": now, "msg": alert_msg})
                _port_scan_tracker[src_ip].clear()

        # Rule 2: Large Packet
        size = len(pkt)
        if size > 1400:
            alert_msg = f"⚠️ LARGE PACKET: {src_ip} sent {size} bytes to {pkt[IP].dst}"
            with lock:
                if not any(alert_msg in a["msg"] for a in alert_log):
                    alert_log.appendleft({"time": now, "msg": alert_msg})

        entry = {
            "time":  now,
            "proto": _classify(pkt),
            "src":   src_ip,
            "dst":   pkt[IP].dst,
            "bytes": size,
        }
        with lock:
            packet_log.append(entry)
            proto_counter[entry["proto"]] += 1
            src_counter[entry["src"]] += 1
            dst_counter[entry["dst"]] += 1

    try:
        iface = conf.ifaces.dev_from_name(IFACE_NAME).network_name
    except Exception:
        iface = IFACE_FALLBACK

    def _sniff_loop():
        try:
            sniff(iface=iface, filter="ip", prn=_handle, store=False)
        except Exception as e:
            print(f"Sniffer crashed: {e}")

    t = threading.Thread(target=_sniff_loop, daemon=True)
    t.start()
    
    return packet_log, raw_pcap_buffer, proto_counter, src_counter, dst_counter, lock, iface, alert_log

# Init sniffer
packet_log, raw_pcap_buffer, proto_counter, src_counter, dst_counter, lock, iface, alert_log = start_sniffer()

st.set_page_config(page_title="Network Traffic Monitor", layout="wide")
st.title("📡 Live Network Traffic Dashboard")

# Sidebar
st.sidebar.divider()
st.sidebar.subheader("📥 Export Data")

if st.sidebar.button("Save to PCAP (for Wireshark)"):
    if len(raw_pcap_buffer) > 0:
        with lock:
            packets_to_save = list(raw_pcap_buffer)
        
        # Generate filename with current timestamp
        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"captures/traffic_{timestamp}.pcap"
        
        # Ensure folder exists
        os.makedirs("captures", exist_ok=True)
        
        # Save using Scapy
        wrpcap(filename, packets_to_save)
        st.sidebar.success(f"Saved {len(packets_to_save)} packets to {filename}!")
    else:
        st.sidebar.warning("No packets in buffer to save.")

if st.sidebar.button("Save to CSV"):
    with lock:
        df = pd.DataFrame(packet_log)
        df.to_csv("captures/exported_traffic.csv", index=False)
        st.sidebar.success("Saved to captures/exported_traffic.csv")

if st.sidebar.button("Clear Alerts"):
    with lock:
        alert_log.clear()

st.sidebar.caption(f"Interface: {iface}")
refresh = st.sidebar.slider("Refresh interval (seconds)", 1, 10, 2)

with lock:
    log_snapshot   = list(packet_log)
    proto_snapshot = dict(proto_counter)
    src_snapshot   = dict(src_counter)
    dst_snapshot   = dict(dst_counter)
    alerts_snapshot = list(alert_log)

# --- ALERT DISPLAY ---
if alerts_snapshot:
    st.subheader("🚨 Security Alerts")
    for a in alerts_snapshot:
        time_str = datetime.datetime.fromtimestamp(a["time"]).strftime('%H:%M:%S')
        st.error(f"[{time_str}] {a['msg']}")
    st.divider()

col1, col2, col3, col4 = st.columns(4)
col1.metric("Packets (buffer)", len(log_snapshot))
col2.metric("Total bytes", sum(p["bytes"] for p in log_snapshot))
col3.metric("Unique source IPs", len(src_snapshot))
col4.metric("Unique dest IPs", len(dst_snapshot))

st.divider()

left, right = st.columns(2)
with left:
    st.subheader("Protocol mix")
    if proto_snapshot:
        df_proto = pd.DataFrame({"proto": list(proto_snapshot.keys()), "count": list(proto_snapshot.values())})
        fig = px.pie(df_proto, names="proto", values="count", hole=0.35)
        st.plotly_chart(fig, use_container_width=True)
    else:
        st.info("Waiting for packets… generate some traffic.")

with right:
    st.subheader("Top 10 talkers")
    if src_snapshot:
        top = sorted(src_snapshot.items(), key=lambda x: x[1], reverse=True)[:10]
        df_top = pd.DataFrame(top, columns=["IP", "packets"])
        st.dataframe(df_top, use_container_width=True, height=320)
    else:
        st.info("Waiting for packets…")

st.divider()

st.subheader("Packets per second (last 60 s)")
if log_snapshot:
    df_time = pd.DataFrame(log_snapshot)
    df_time["ts"] = pd.to_datetime(df_time["time"], unit="s")
    df_time["second"] = df_time["ts"].dt.floor("s")
    pps = df_time.groupby("second").size().reset_index(name="packets")
    fig2 = px.line(pps, x="second", y="packets", markers=True)
    st.plotly_chart(fig2, use_container_width=True)
else:
    st.info("No data yet.")

st.divider()

st.subheader("Live packet log (latest 50)")
if log_snapshot:
    df_log = pd.DataFrame(log_snapshot[::-1][:50])
    df_log["ts"] = pd.to_datetime(df_log["time"], unit="s").dt.strftime("%H:%M:%S")
    st.dataframe(df_log[["ts", "proto", "src", "dst", "bytes"]], use_container_width=True, height=280)
else:
    st.info("No packets captured yet.")

time.sleep(refresh)
st.rerun()