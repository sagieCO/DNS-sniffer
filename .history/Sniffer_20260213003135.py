import socket
import struct
import json

# טעינת הרשימה השחורה
with open("Rules.json", "r") as f:
    blacklist = json.load(f)

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("0.0.0.0", 53))
print("The Sniffer System is ready...")

while True:
    # 1. קבלת הנתונים מהרשת (חובה בתוך הלולאה!)
    data, addr = sock.recvfrom(512)
    
    # 2. איפוס המשתנים עבור כל בקשה חדשה
    offset = 12
    labels = []
    
    # 3. פירוק הדומיין (הלוגיקה שלך מצוינת)
    try:
        while True:
            length = data[offset]
            if length == 0:
                offset += 1
                break
            offset += 1
            label = data[offset:offset+length].decode('ascii')
            labels.append(label)
            offset += length
            
        domain = ".".join(labels)   
        print(f"The requested domain is: {domain}")

        # כאן יבוא השלב הבא: בדיקה ב-blacklist ובניית תשובה
        
    except Exception as e:
        print(f"Error parsing packet: {e}")