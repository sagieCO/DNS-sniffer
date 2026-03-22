import json
from scapy.all import *
import socket
from threading import Thread
import time

with open("domains.json", "r") as f:
    blacklist = json.load(f)

dns_cache = {}  # key=domain, value=(response_bytes, expiry_time)
CACHE_TTL = 60  # שניות

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(('0.0.0.0',53))
print("DNS Server is ready")

def handle_request(data, addr):
    packet = DNS(data)
    if packet.qr == 0 and packet.qd is not None:
        domain = packet.qd.qname.decode().strip(".").lower()
        print(f"Requested domain: {domain}")

        # בדיקת cache
        if domain in dns_cache and dns_cache[domain][1] > time.time():
            print(f"Serving {domain} from cache")
            sock.sendto(dns_cache[domain][0], addr)
            return

        # בדיקת blacklist
        if any(domain == b or domain.endswith("." + b) for b in blacklist):
            print(f"Blocking access to: {domain}")
            response = DNS(
                id=packet.id,
                qr=1,
                aa=1,
                qd=packet.qd,
                an=DNSRR(rrname=packet.qd.qname, ttl=CACHE_TTL, rdata="0.0.0.0")
            )
            resp_bytes = bytes(response)
            sock.sendto(resp_bytes, addr)
            dns_cache[domain] = (resp_bytes, time.time() + CACHE_TTL)
            return

        # Forwarding ל-Google
        proxy_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        proxy_sock.settimeout(5)
        try:
            proxy_sock.sendto(data, ("8.8.8.8", 53))
            response, _ = proxy_sock.recvfrom(512)
            sock.sendto(response, addr)
            dns_cache[domain] = (response, time.time() + CACHE_TTL)
            print(f"Forwarded {domain} to Google DNS")
        except socket.timeout:
            print(f"Google DNS timed out for {domain}")
        finally:
            proxy_sock.close()
if __name__ == "__main__":
    while True:
        data, addr = sock.recvfrom(512)
        Thread(target=handle_request, args=(data, addr)).start()