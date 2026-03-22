import json
from scapy.all import *
import socket

with open("domains.json", "r") as f:
    blacklist = json.load(f)
sock = socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
sock.bind(('0.0.0.0',53))

print("DNS Server is ready")

while True:
    data,addr = sock.recvfrom(512)

    packet = DNS(data)
    if packet.qr == 0 and packet.qd is not None:
        domain=packet.qr.qname.decode().strip(".").lower()
        print(f"Requested domain: {domain}")
        
        if domain in blacklist:
            print(f"Blocking access to: {domain}")

            response = DNS(
                id=packet.id,        # אותו Transaction ID
                qr=1,                # זו תגובה
                aa=1,                # Authoritative Answer
                qd=packet.qd,        # אותה שאלה
                an=DNSRR(
                    rrname=packet.qd.qname,
                    ttl=60,
                    rdata="0.0.0.0"
                )
            )

            sock.sendto(bytes(response), addr)
