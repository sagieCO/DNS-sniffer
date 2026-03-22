import socket
import struct
import json
import time

dns_cache={}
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
        if domain not in dns_cache:
             dns_cache[domain]=True
            print(f"Added to cache: {domain}")

        
    except Exception as e:
        print(f"Error parsing packet: {e}")
    
    # if domain in blacklist:
    #     print(f"blocking access to :{domain}")

    #     transaction_id = data[:2]
    #     flags = struct.pack('!H',0x8180)
    #     counts = struct.pack('!HHHH',1,1,0,0)
    #     header = transaction_id+flags+counts

    #     question_section = data[12:offset + 4]

    #     name_pointer = struct.pack('!H', 0xc00c)
    #     answer_metadata = struct.pack('!HHIH', 1, 1, 60, 4)
    #     bad_ip = socket.inet_aton("0.0.0.0")
    
    #     response = transaction_id + flags + counts + question_section + name_pointer + answer_metadata + bad_ip        
    #     sock.sendto(response, addr)
    # else:
    #     print(f"access allowed for:{domain}")
    #     proxy_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    #     proxy_sock.sendto(data, ("8.8.8.8", 53))

    #     proxy_sock.settimeout(2)
    #     try:
    #         real_response, _ = proxy_sock.recvfrom(512)
            
    #         sock.sendto(real_response, addr)
    #     except socket.timeout:
    #         print("Google DNS timed out")
    #     finally:
    #         proxy_sock.close()

    
