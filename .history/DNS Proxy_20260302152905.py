import json
from scapy.all import *
import socket
from threading import Thread
import time

with open("domains.json", "r") as f:
    blacklist = json.load(f)

dns_cache = {}  # key=domain, value=(response_bytes, expiry_time)

sock = socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
sock.bind(('0.0.0.0',53))

print("DNS Server is ready")

while True:
    data,addr = sock.recvfrom(512)
    Thread(target=handle_request, args=(data, addr)).start()
    packet = DNS(data)
    if packet.qr == 0 and packet.qd is not None:
        domain=packet.qd.qname.decode().strip(".").lower()
        print(f"Requested domain: {domain}")
        
        if domain in dns_cache and dns_cache[domain][1] > time.time():
            sock.sendto(dns_cache[domain][0], addr)



        if domain in blacklist:
            print(f"Blocking access to: {domain}")

            response = DNS(
                id=packet.id,        
                qr=1,                
                aa=1,                
                qd=packet.qd,       
                an=DNSRR(
                    rrname=packet.qd.qname,
                    ttl=60,
                    rdata="0.0.0.0"
                )
            )

            sock.sendto(bytes(response), addr)
        else:
            print(f"Forwarding to goole DNS: {domain}")
            proxy_sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
            proxy_sock.sendto(data,('8.8.8.8',53))
            proxy_sock.settimeout(5)
            try:
                response, _ = proxy_sock.recvfrom(512)
                
                sock.sendto(response, addr)
            except socket.timeout:
                print(f"Google DNS timed out for {domain}")
            finally:
                proxy_sock.close()