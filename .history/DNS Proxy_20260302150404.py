import json
from scapy.all import *
import socket

sock = socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
sock.bind(('0.0.0.0',53))

print(f"DNS Server is ready")
