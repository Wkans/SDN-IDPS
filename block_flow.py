#!/usr/bin/env python3
"""
Snort Alert Monitor + OpenDaylight Auto-Block
Tự động chặn IP nguồn khi Snort phát hiện alert
"""
import subprocess
import re
import sys
import os
import pty
import requests
import json
from requests.auth import HTTPBasicAuth
import time

# ========== CẤU HÌNH OPENDAYLIGHT ==========
ODL_IP = "192.168.198.131"
ODL_PORT = "8181"
ODL_USERNAME = "admin"
ODL_PASSWORD = "admin"
NODE_ID = "openflow:1"
TABLE_ID = 0
BASE_FLOW_ID = 100  # ID flow bắt đầu (sẽ tăng dần)

# ========== CẤU HÌNH SNORT ==========
SNORT_INTERFACE = "s1-eth1"
SNORT_CONFIG = "/etc/snort/snort.conf"

# ========== REGEX PATTERN ==========
REGEX_SRC_IP = re.compile(r'(\d+\.\d+\.\d+\.\d+)\s*->')

# ========== DANH SÁCH IP ĐÃ CHẶN ==========
blocked_ips = set()
flow_counter = BASE_FLOW_ID


def block_ip_on_odl(src_ip):
    """
    Tạo flow rule trên OpenDaylight để DROP traffic từ IP nguồn
    """
    global flow_counter

    if src_ip in blocked_ips:
        print(f"[!] IP {src_ip} đã được chặn trước đó")
        return False

    flow_id = str(flow_counter)
    flow_counter += 1

    # URL RESTCONF
    url = f"http://{ODL_IP}:{ODL_PORT}/restconf/config/opendaylight-inventory:nodes/" \
          f"node/{NODE_ID}/table/{TABLE_ID}/flow/{flow_id}"

    # Payload flow rule để DROP
    payload = {
        "flow": [
            {
                "id": flow_id,
                "table_id": TABLE_ID,
                "priority": 100,
                "idle-timeout": 0,
                "hard-timeout": 0,
                "match": {
                    "ipv4-source": f"{src_ip}/32",
                    "ethernet-match": {
                        "ethernet-type": {
                            "type": 2048  # IPv4
                        }
                    }
                },
                "instructions": {
                    "instruction": [
                        {
                            "order": 0,
                            "apply-actions": {
                                "action": []  # Không có action => DROP
                            }
                        }
                    ]
                }
            }
        ]
    }

    # Gửi yêu cầu REST API
    headers = {"Content-Type": "application/json"}

    try:
        response = requests.put(
            url,
            data=json.dumps(payload),
            headers=headers,
            auth=HTTPBasicAuth(ODL_USERNAME, ODL_PASSWORD),
            timeout=5
        )

        if response.status_code in [200, 201, 204]:
            blocked_ips.add(src_ip)
            print(f"[✓] ĐÃ CHẶN: {src_ip} (Flow ID: {flow_id})\n\r")
            return True
        else:
            print(f"[✗] LỖI CHẶN {src_ip}: HTTP {response.status_code}")
            print(f"    Chi tiết: {response.text[:200]}")
            return False

    except requests.exceptions.RequestException as e:
        print(f"[✗] LỖI KẾT NỐI ODL: {e}")
        return False


def parse_snort_alert(line):
    """
    Trích xuất IP nguồn từ dòng alert Snort
    """
    match = REGEX_SRC_IP.search(line)
    if match:
        return match.group(1)
    return None


def monitor_snort():
    """
    Giám sát Snort và tự động chặn IP nguồn khi có alert
    """
    print("=" * 80)
    print("SNORT + OPENDAYLIGHT AUTO-BLOCK SYSTEM")
    print("=" * 80)
    print(f"[*] Interface: {SNORT_INTERFACE}")
    print(f"[*] Config: {SNORT_CONFIG}")
    print(f"[*] ODL Controller: {ODL_IP}:{ODL_PORT}")
    print(f"[*] Switch Node: {NODE_ID}")
    print("=" * 80)

    # Tạo PTY để đọc output Snort realtime
    master, slave = pty.openpty()

    snort_cmd = [
        "sudo", "snort",
        "-q",
        "-A", "console",
        "-u", "snort",
        "-g", "snort",
        "-c", SNORT_CONFIG,
        "-i", SNORT_INTERFACE
    ]

    process = subprocess.Popen(
        snort_cmd,
        stdout=slave,
        stderr=slave,
        close_fds=True
    )

    os.close(slave)

    print("\n[*] Snort đang chạy, chờ alert để chặn tự động...\n")

    try:
        buffer = ""
        while True:
            data = os.read(master, 4096).decode("utf-8", errors="ignore").replace("\r", "")
            if not data:
                break

            buffer += data

            while "\n" in buffer:
                line, buffer = buffer.split("\n", 1)
                line = line.rstrip("\n")

                if not line:
                    continue

                # Lấy IP nguồn từ alert
                src_ip = parse_snort_alert(line)

                if src_ip:
                    clean_line = line.lstrip()
                    print(f"Alert: {clean_line[:100]}...\n\r")

                    # Tự động chặn IP
                    block_ip_on_odl(src_ip)

    except KeyboardInterrupt:
        print("\n\n[*] Dừng theo yêu cầu người dùng.")

    finally:
        print("\n[*] Đang dừng Snort...")
        process.terminate()

        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()

        os.close(master)

        # Hiển thị thống kê
        print("\n" + "=" * 80)
        print("THỐNG KÊ CHẶN")
        print("=" * 80)
        print(f"Tổng số IP đã chặn: {len(blocked_ips)}")
        if blocked_ips:
            print("Danh sách IP:")
            for ip in sorted(blocked_ips):
                print(f"  - {ip}")
        print("=" * 80)


if __name__ == "__main__":
    monitor_snort()