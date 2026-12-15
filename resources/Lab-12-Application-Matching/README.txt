CISCO FIREPOWER — STUDY & HANDS-ON LAB GUIDE
Lab 12: Application Identification and Packet-Level Verification
Version 1.0 | Offline teaching assets

Read Lab 12 in the book, then open a PCAP in Wireshark.
Each capture is a separate TCP connection; do not merge them as a single trace.
The HTTPS captures use the same test hostname, portal.example.test, and disposable
self-signed certificate. The optional key logs are for the matching capture only.
To view the decrypted HTTP exchange, configure the matching TLS key log in
Wireshark TLS protocol preferences, reload, and clear the setting afterward.
The HTTP flows use documentation-only IP addresses (192.0.2.10, 198.51.100.20).
These files are synthetic Ethernet/IP/TCP packet sequences, not wire captures
from a firewall. TLS record bytes come from a genuine OpenSSL MemoryBIO exchange.
Live Wireshark/TShark and appliance verification are outside the publication validation scope.
See validation.txt for the tests performed and file SHA-256 values.
The optional build_pcaps.py regenerates captures using Python 3 and OpenSSL;
regeneration creates new TLS session keys, certificates and hashes.
Do not use the test key logs with production traffic.
