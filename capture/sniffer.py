# capture/sniffer.py
# Real-time IPv4 packet sniffer for the Network Traffic Analysis project.
# Run from an elevated (Administrator) CMD so Npcap can open the adapter.

from scapy.all import sniff, conf, IP, TCP, UDP, ICMP

# --- 1. Adapter -------------------------------------------------------------
IFACE_NAME = "Realtek RTL8852BE WiFi 6 802.11ax PCIe Adapter"

try:
    IFACE = conf.ifaces.dev_from_name(IFACE_NAME).network_name
except Exception:
    IFACE = r"\Device\NPF_{82C25ADB-9A0E-41A2-ADC5-F44CCAD4EAFA}"

print(f"Using interface: {IFACE}")

# --- 2. Protocol classifier -------------------------------------------------
def classify(pkt):
    if TCP in pkt:
        return "TCP"
    if UDP in pkt:
        return "UDP"
    if ICMP in pkt:
        return "ICMP"
    return f"OTHER({pkt[IP].proto})"

# --- 3. Per-packet handler --------------------------------------------------
def process_packet(pkt):
    if IP not in pkt:
        return
    proto = classify(pkt)
    src   = pkt[IP].src
    dst   = pkt[IP].dst
    size  = len(pkt)
    print(f"[{proto:8s}] {src:15s} -> {dst:15s}  {size:4d} bytes")

# --- 4. Start sniffing ------------------------------------------------------
print("Capturing 20 IPv4 packets — open a website or ping now!")
print("-" * 70)

try:
    sniff(
        iface=IFACE,
        filter="ip",          # only IPv4 counts toward `count`
        prn=process_packet,
        count=20,
        store=False,
    )
except PermissionError:
    print("ERROR: need Administrator privileges. Re-run from an elevated CMD.")
except Exception as e:
    print(f"ERROR: {type(e).__name__}: {e}")

print("-" * 70)
print("Capture finished.")