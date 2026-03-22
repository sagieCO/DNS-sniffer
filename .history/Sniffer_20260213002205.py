import socket
import struct
import json

with open("Rules.json","r") as f:
    blacklist = json.load(f)

sock = socket.socket(socket.AD_)