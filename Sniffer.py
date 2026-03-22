import socket
import struct
import json

with open("Rules.json", "r") as f:
    blacklist = json.load(f)

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("0.0.0.0", 53))
print("The Sniffer System is ready...")

while True:
    data, addr = sock.recvfrom(512) #recieve data from network
    
    offset = 12
    labels = []
    #goole.com - 0x6 g o o g l e 
    try:    #building domain from QNAME
        while True:
            length = data[offset]
            if length == 0:
                offset += 1
                break
            offset += 1
            label = data[offset:offset+length].decode('ascii')
            labels.append(label)
            offset += length
            
        domain = ".".join(labels).strip().lower()  
        print(f"The requested domain is: {domain}")

        
    except Exception as e:
        print(f"Error parsing packet: {e}")
    
    if domain in blacklist:
        print(f"Blocking access to :{domain}")

        transaction_id = data[:2]
        flags = struct.pack('!H',0x8180) # changing flags
        counts = struct.pack('!HHHH',1,1,0,0) # 1- response | 1 - ans 
        header = transaction_id+flags+counts

        question_section = data[12:offset + 4]  # Qtype + Qclass 

        name_pointer = struct.pack('!H', 0xc00c) # c - 12 
        answer_metadata = struct.pack('!HHIH', 1, 1, 60, 4) # 1-type(A) | 1 - class | 60 - TTL | 4 - length
        bad_ip = socket.inet_aton("0.0.0.0")
        
        response = transaction_id + flags + counts + question_section + name_pointer + answer_metadata + bad_ip        
        sock.sendto(response, addr)
    else:
        print(f"access allowed for:{domain}")
        proxy_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        dst_addr=("8.8.8.8", 53)
        proxy_sock.sendto(data, dst_addr)

        proxy_sock.settimeout(2)
        try:
            real_response, _ = proxy_sock.recvfrom(512)
            
            sock.sendto(real_response, addr)
        except socket.timeout:
            print("Google DNS timed out")
        finally:
            proxy_sock.close()

    
