\# 📡 Network Traffic Analyzer \& Threat Detection Dashboard



A real-time network packet sniffer and threat detection dashboard built with Python, Scapy, and Streamlit. 



\## 📌 Features

\- \*\*Live Packet Capture:\*\* Captures live IPv4 traffic on Windows using Npcap.

\- \*\*Protocol Analysis:\*\* Classifies traffic into TCP, UDP, ICMP, and Other.

\- \*\*Interactive Dashboard:\*\* Real-time Pie Charts (Protocol mix), Top Talkers, and Packets-Per-Second graphs using Plotly.

\- \*\*Threat Detection Engine:\*\* Custom anomaly detection rules for:

&#x20; - 🚨 \*\*Port Scans:\*\* Alerts if a single IP hits >15 ports in 10 seconds.

&#x20; - ⚠️ \*\*Large Packets:\*\* Alerts on potential data exfiltration attempts.

\- \*\*PCAP Export:\*\* Export captured traffic to `.pcap` for deep forensics in Wireshark.



\## 🏗️ Architecture

1\. \*\*Capture:\*\* `Scapy` runs a background thread to sniff packets.

2\. \*\*Analysis:\*\* Packets are parsed and analyzed using `Pandas`.

3\. \*\*Detection:\*\* Custom rules evaluate traffic for anomalies.

4\. \*\*Visualization:\*\* `Streamlit` renders the real-time frontend UI.

5\. \*\*Concurrency:\*\* Thread locks (`threading.Lock`) and `st.cache\_resource` are used to safely share data between the sniffer and the UI without blocking.



\## ⚙️ Prerequisites

\- \*\*Windows OS\*\*

\- \*\*Npcap\*\* (Installed via Wireshark)

\- Python 3.11+



\## 🚀 Installation \& Usage



1\. Clone the repository:

&#x20;  ```bash

&#x20;  git clone https://github.com/chaitu195/Network-Traffic-Analysis-and-Protocol-Monitoring.git

&#x20;  cd Network-Traffic-Analysis-and-Protocol-Monitoring


2. Create a virtual environment and activate it:

&#x20;bash

python -m venv venv

.\\venv\\Scripts\\activate


3. Install dependencies:



bash

pip install scapy streamlit pandas plotly

4. Run the dashboard (Requires Administrator privileges):



cmd

python -m streamlit run dashboard/app.py



