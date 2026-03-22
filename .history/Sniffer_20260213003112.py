import socket
import struct
import json


with open("Rules.json","r") as f:
    blacklist = json.load(f)

sock = socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
sock.bind(("0.0.0.0",53))#port 53 - DNS 
print("the Sniffer System is ready")


while True:
    data, addr = sock.recvfrom(512)
    offest = 12
    labels=[]
    length = data[offest]
    if length==0:#end of the data domain
        offest+=1
        break
    offest+=1
    label = data[offest:offest+length].decode('ascii')
    labels.apped(label)
    offest+=length
domain = ".".join(labels)   
print(f"the requested domain is :{domain}") 

while