import json
from scapy.all import *
import socket
from threading import Thread
import time

with open("domains.json", "r") as f:
    blacklist = json.load(f)

dns_cache = {}  # key=domain, value=(response_bytes, expiry_time)
CACHE_TTL = 60  

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(('0.0.0.0',53))
print("DNS Server is ready")

def cache_clean():
    while True:
        now = time.time()
        expired_domains = [] 
        
        for domain, (data, expiry) in dns_cache.items():
            if expiry <= now:
                expired_domains.append(domain)
        
        for domain in expired_domains:
            print(f"[CACHE] Removing expired domain: {domain}")
            if domain in dns_cache:
                del dns_cache[domain]
        
        time.sleep(5) 

def handle_request(data, addr):
    try:
        packet = DNS(data)
    except Exception as e:
        print(f"[ERROR] Failed to parse DNS packet: {e}")
        return

    if packet.qr == 0 and packet.qd is not None:# 0 - request | 1 - response
        domain = packet.qd.qname.decode().strip(".").lower()
        print(f"[REQUEST] {domain} from {addr}")

        if domain in dns_cache and dns_cache[domain][1] > time.time():
            print(f"[CACHE] Serving {domain} from cache")
            sock.sendto(dns_cache[domain][0], addr)
            return

# 1. קודם כל, נבדוק אם האתר נמצא ברשימה השחורה
# אנחנו יוצרים "תנאי חסימה" בצורה נקייה
        is_blocked = any(domain == b or domain.endswith("." + b) for b in blacklist)

# 2. עכשיו נשתמש בתנאי הזה בצורה פשוטה
        if is_blocked:
            print(f"[BLOCK] Blocking access to: {domain}")

    # בניית התשובה המזויפת (Spoofing)
        response = DNS(
            id=packet.id,    # המספר המזהה של הבקשה המקורית
            qr=1,            # 1 אומר שזו תשובה (Response)
            aa=1,            # סימון שאנחנו ה"סמכות" על הדומיין
            qd=packet.qd,    # מעתיקים את השאלה המקורית לתשובה
            an=DNSRR(        # מוסיפים את רשומת התשובה השקרית
                rrname=packet.qd.qname, 
                ttl=CACHE_TTL, 
                rdata="0.0.0.0" # הכתובת המזויפת שחוסמת את האתר
            )
        )

    # הפיכת האובייקט של Scapy לבתים (מידע גולמי למשלוח)
        resp_bytes = bytes(response)

    # שליחת התשובה המזויפת ישירות למי שביקש (addr)
        sock.sendto(resp_bytes, addr)

    # שמירה בזיכרון (Cache) כדי לא לבדוק שוב את הרשימה השחורה בעוד רגע
        dns_cache[domain] = (resp_bytes, time.time() + CACHE_TTL)
    
        print(f"[CACHE] Added blocked domain to cache: {domain}")
    
    # יוצאים מהפונקציה - סיימנו לטפל בבקשה הזו
        return

        proxy_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        proxy_sock.settimeout(5)
        print("going to google DNS")
        try:
            proxy_sock.sendto(data, ("8.8.8.8", 53))
            response, _ = proxy_sock.recvfrom(512)
            sock.sendto(response, addr)
            dns_cache[domain] = (response, time.time() + CACHE_TTL)
            print(f"[FORWARD] Forwarded {domain} to Google DNS and added to cache")
        except socket.timeout:
            print(f"[TIMEOUT] Google DNS timed out for {domain}")
        finally:
            proxy_sock.close()

if __name__ == "__main__":
    Thread(target=cache_clean, daemon=True).start()

    while True:
        print("waiting for data...")

        data, addr = sock.recvfrom(512)
        print("got packet")
        Thread(target=handle_request, args=(data, addr), daemon=True).start()