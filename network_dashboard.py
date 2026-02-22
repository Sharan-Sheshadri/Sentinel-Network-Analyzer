import streamlit as st
import pandas as pd
import time
import threading
import matplotlib.pyplot as plt
import requests
from scapy.all import sniff, IP, TCP, UDP, ICMP
from datetime import datetime

# --- PAGE CONFIG ---
st.set_page_config(page_title="Sentinel Network Analyzer", layout="wide")

# ==============================
#        SECURITY ENGINE
# ==============================

def analyze_packet_security(packet):
    status = "✅ Clean"

    if packet.haslayer(TCP):
        port = packet[TCP].dport

        if port == 23:
            status = "🚨 CRITICAL: Telnet Detected"
        elif port == 21:
            status = "⚠️ WARNING: FTP Detected"
        elif port == 445:
            status = "🔍 INFO: SMB Activity"

    if len(packet) > 1400:
        status = "⚠️ NOTICE: Large Packet"

    return status


def get_protocol_name(packet):
    if packet.haslayer(TCP):
        return "TCP"
    elif packet.haslayer(UDP):
        return "UDP"
    elif packet.haslayer(ICMP):
        return "ICMP"
    else:
        return "Other"


# --- SEVERITY CLASSIFIER ---
def classify_severity(status):
    if "CRITICAL" in status:
        return "Critical"
    elif "WARNING" in status:
        return "Warning"
    elif "NOTICE" in status:
        return "Notice"
    else:
        return "Clean"


# --- GEO IP LOOKUP ---
geo_cache = {}

def get_geo_location(ip):
    if ip in geo_cache:
        return geo_cache[ip]

    try:
        response = requests.get(
            f"http://ip-api.com/json/{ip}?fields=status,lat,lon",
            timeout=3
        )
        data = response.json()

        if data["status"] == "success":
            geo_cache[ip] = (data["lat"], data["lon"])
            return geo_cache[ip]
        else:
            return None
    except:
        return None


# ==============================
#        DATA STORAGE
# ==============================

class PacketStorage:
    def __init__(self):
        self.data = []
        self.lock = threading.Lock()

    def add_packet(self, packet):
        if packet.haslayer(IP):
            packet_info = {
                "timestamp": datetime.now().strftime("%H:%M:%S"),
                "source": packet[IP].src,
                "destination": packet[IP].dst,
                "protocol": get_protocol_name(packet),
                "size": len(packet),
                "security_status": analyze_packet_security(packet)
            }

            with self.lock:
                self.data.append(packet_info)
                if len(self.data) > 300:
                    self.data.pop(0)


# --- CREATE STORAGE ---
if "packet_storage" not in st.session_state:
    st.session_state.packet_storage = PacketStorage()

storage = st.session_state.packet_storage


# --- START SNIFFER THREAD ONCE ---
if "sniffer_started" not in st.session_state:
    st.session_state.sniffer_started = True

    def start_sniffing():
        sniff(prn=storage.add_packet, store=0)

    thread = threading.Thread(target=start_sniffing, daemon=True)
    thread.start()


# ==============================
#               UI
# ==============================

st.title("🛰️ Sentinel Real-Time Network Analysis")
st.markdown("---")

# --- SIDEBAR FILTER ---
st.sidebar.header("Traffic Filters")

selected_protocol = st.sidebar.selectbox(
    "Filter by Protocol",
    ["All", "TCP", "UDP", "ICMP", "Other"]
)

# --- FIREWALL RULE SIMULATION ---
st.sidebar.markdown("---")
st.sidebar.header("Firewall Rule Simulation")

block_ip = st.sidebar.text_input("Block Source IP")

block_protocol = st.sidebar.selectbox(
    "Block Protocol",
    ["None", "TCP", "UDP", "ICMP", "Other"]
)

col1, col2, col3, col4 = st.columns(4)

# --- DATAFRAME CREATION ---
with storage.lock:
    df = pd.DataFrame(storage.data)

original_packet_count = len(df)

# --- APPLY PROTOCOL FILTER ---
if not df.empty and selected_protocol != "All":
    df = df[df["protocol"] == selected_protocol]

# --- APPLY FIREWALL SIMULATION ---
if not df.empty:

    if block_ip:
        df = df[df["source"] != block_ip]

    if block_protocol != "None":
        df = df[df["protocol"] != block_protocol]

blocked_packets = original_packet_count - len(df)


if df.empty:
    st.info("Waiting for packets... (Run as Admin & Ensure Npcap Installed)")
else:

    # --- METRICS ---
    with col1:
        st.metric("Total Packets Captured", len(df))

    with col2:
        threats = df[df["security_status"].str.contains("🚨|⚠️")].shape[0]
        st.metric("Threat Alerts Detected", threats)

    with col3:
        st.metric("Unique Source IPs", df["source"].nunique())

    with col4:
        st.metric("Blocked by Firewall Rules", blocked_packets)

    # --- LIVE TABLE ---
    st.subheader("Live Traffic Feed")
    st.dataframe(df.tail(15), use_container_width=True)

    # --- PROTOCOL DISTRIBUTION ---
    st.subheader("Protocol Distribution")
    st.bar_chart(df["protocol"].value_counts())

    # --- PACKETS PER SECOND ---
    st.subheader("Packets Per Second")
    pps = df["timestamp"].value_counts().sort_index()
    st.line_chart(pps)

    # --- SEVERITY PIE CHART ---
    st.subheader("Threat Severity Distribution")

    df["severity"] = df["security_status"].apply(classify_severity)
    severity_counts = df["severity"].value_counts()

    fig, ax = plt.subplots()
    severity_counts.plot.pie(autopct="%1.1f%%", ax=ax)
    ax.set_ylabel("")
    st.pyplot(fig)
    plt.close(fig)

    # --- EXPORT LOGS BUTTON ---
    st.subheader("Export Captured Logs")

    csv_data = df.to_csv(index=False).encode("utf-8")

    st.download_button(
        label="Download Traffic Logs as CSV",
        data=csv_data,
        file_name="sentinel_network_logs.csv",
        mime="text/csv"
    )

    # --- GEO-IP MAP ---
    st.subheader("Global Traffic Map")

    map_data = []

    unique_ips = df["source"].unique()

    for ip in unique_ips:
        location = get_geo_location(ip)
        if location:
            map_data.append({
                "lat": location[0],
                "lon": location[1]
            })

    if map_data:
        map_df = pd.DataFrame(map_data)
        st.map(map_df)
    else:
        st.info("Geo data not available for local/private IPs.")


# --- AUTO REFRESH ---
time.sleep(2)
st.rerun()