# Snort + OpenDaylight Auto-Block IDS

🚨 **Reactive Intrusion Detection System for Software Defined Networking (SDN)**  
Automatically detects attacks using **Snort** and **blocks malicious source IPs** in real time via **OpenDaylight (ODL)** using RESTCONF APIs.

---

## 📌 Overview

This project implements a **reactive IDS mechanism** in an **SDN environment**, where:

- **Snort** acts as the intrusion detection system  
- **OpenDaylight (ODL)** is the SDN controller  
- When Snort raises an alert, the Python script:
  - Extracts the **source IP address**
  - Sends a **RESTCONF request** to OpenDaylight
  - Installs an **OpenFlow DROP rule** on the switch
- Malicious traffic is **blocked automatically and immediately**

---

## 🏗️ System Architecture

<img width="1771" height="1044" alt="Screenshot 2025-11-05 212608" src="https://github.com/user-attachments/assets/b311a7ac-f811-4a17-9dbe-a7412d437a7d" />

---

## ✨ Features

- 🔍 Real-time Snort alert monitoring  
- 📌 Automatic source IP extraction  
- 🔐 Dynamic OpenFlow DROP rule installation  
- 🚫 Duplicate IP blocking prevention  
- 📊 Blocked IP statistics summary  
- ⚡ Fast, fully automated response  

---

## 🧰 Technologies Used

| Component | Technology |
|---|---|
| IDS | Snort |
| SDN Controller | OpenDaylight |
| Switch | Open vSwitch (OpenFlow 1.3) |
| Language | Python 3 |
| API | RESTCONF |
| Authentication | HTTP Basic Auth |

---

## ⚙️ System Requirements

- Ubuntu 18.04 / 20.04  
- Python 3.6+  
- Snort (configured and running)  
- OpenDaylight Controller  
- Open vSwitch connected to ODL  
- `sudo` privileges  

