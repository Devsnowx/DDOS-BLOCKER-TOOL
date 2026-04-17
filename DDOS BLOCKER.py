#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Created on Thu Apr 16 20:05:10 2026

@author: snowx
"""

import os
import sys
import time
from scapy.all import sniff, IP
from collection import defaultdict

THRESHOLD =100

print(f"THRESHOLD: " ,{THRESHOLD})

def packetcallback(packet):
    srcip =packetip.srcip
    packetcount[srcip] += 1
    
    currenttime = time.time()
    timeinterval =currenttime-starttime
    
    if timeinterval >= 1 :
        for ip, count in packetcount, items():
            packetrate = count/timeinterval
            
            #this section counts if rate exceeds our threshold
            
            if packetrate > THRESHOLD and ip not in blockedips:
                print(f"Blocking IP: {ip}, packetrate:{packetrate}")
                os.system(f"iptables -A INPUT -s {ip} -j DROP")
                blockedips.add(ip)
                
    packetcount.clear()
    starttime[0] = currenttime
    
    
if __name__ == "__main__":
    if os.getuid () != 0:
        print("this script can only be run as root.")
        sys.exit(1)
        
        
    packetcount = defaultdict(int)
    starttime = [time.time()]
    blockedips = set ()
    
    print("Monitoring traffic for potential DoS atttack...")
    sniff(filter ="ip" , prn=packetcallback)   