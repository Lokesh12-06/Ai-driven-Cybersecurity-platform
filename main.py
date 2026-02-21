from scapy.all import rdpcap, IP
import socket
import pandas as pd
from datetime import datetime

PCAP_FILE = "traffic.pcap"
COMMON_PORTS = [22, 80, 443, 3389]

def guess_os_from_ttl(ttl):
    return "Windows (Legacy)" if ttl >= 128 else "Linux / Modern OS"

def classify_device_type(ip, os_guess):
    if ip.endswith(".1"):
        return "Router"
    if "Windows" in os_guess:
        return "Laptop / PC"
    return "Mobile / Server"

def count_open_ports(ip):
    count = 0
    for port in COMMON_PORTS:
        try:
            s = socket.socket()
            s.settimeout(0.3)
            s.connect((ip, port))
            count += 1
            s.close()
        except:
            pass
    return count

def classify_risk(os_guess, ports):
    if ports >= 2 or "Windows" in os_guess:
        return "HIGH", "High Attack Surface"
    elif ports == 1:
        return "MEDIUM", "Medium Attack Surface"
    else:
        return "LOW", "Low Attack Surface"

packets = rdpcap(PCAP_FILE)
devices = {}

for pkt in packets:
    if IP in pkt:
        ip = pkt[IP].src
        if ip not in devices:
            os_guess = guess_os_from_ttl(pkt[IP].ttl)
            device_type = classify_device_type(ip, os_guess)
            ports = count_open_ports(ip)
            risk, attack = classify_risk(os_guess, ports)
            firewall = "BLOCK" if risk == "HIGH" else "ALLOW"

            devices[ip] = {
                "IP Address": ip,
                "Device Type": device_type,
                "OS Guess": os_guess,
                "Risk Level": risk,
                "Open Ports Count": ports,
                "Attack Surface Impact": attack,
                "Firewall Action": firewall
            }

df = pd.DataFrame(devices.values())
df["Last Scan"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
df.to_json("security_report.json", orient="records", indent=2)

print("security_report.json generated")
print("Total Devices:", len(df))