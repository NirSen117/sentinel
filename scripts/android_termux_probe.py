#!/usr/bin/env python3
"""Optional Android Termux TCP-connect demonstration to a user-owned laptop."""
import argparse, ipaddress, socket, time
ALLOWED_PORTS=[22,80,443,8000,8501,8766,9000,9999]
def main():
    p=argparse.ArgumentParser()
    p.add_argument("--target",required=True,help="Your own laptop's private LAN IPv4 address")
    p.add_argument("--delay",type=float,default=0.15)
    a=p.parse_args()
    ip=ipaddress.ip_address(a.target)
    if ip.version!=4 or not ip.is_private: raise SystemExit("Target must be a private IPv4 address.")
    if not 0.05<=a.delay<=2: raise SystemExit("delay must be 0.05–2 seconds")
    print(f"Sending {len(ALLOWED_PORTS)} bounded TCP connection attempts to {ip}; Ctrl+C to stop.")
    for port in ALLOWED_PORTS:
        try:
            with socket.create_connection((str(ip),port),timeout=0.5): print(port,"connected")
        except OSError: print(port,"closed/refused")
        time.sleep(a.delay)
if __name__=="__main__": main()
