CISCO FIREPOWER COMPANION LAB RESOURCES | Lab 6 | NAT/PAT V1

Open the eight .pcap files in Wireshark. Pair files by case prefix:
A_dynamic_pat: 22 frames per side; two overlapping HTTP flows.
B_static_pat: 11 frames per side; outside TCP/18080 -> inside TCP/8080.
C_identity_nat: 11 frames per side; unchanged addresses and ports.
D_missing_return: four inside frames, two outside frames; missing SYN/ACKs.
See Lab 6 in the book for filters and tasks.

These are synthetic Ethernet/IPv4/TCP packet sequences, not FTD recordings.
The model uses next-hop MAC labels, no TCP options, fixed relative timing,
unchanged TCP sequence numbers and documentation-only outside addresses.
Exact mapped ports, sequence normalisation and capture behaviour on FTD may differ.
No device logs or appliance test results are included. No packet replay is required.
Live Wireshark/TShark and appliance verification are outside the publication validation scope.

To regenerate and validate, extract this ZIP and run with Python 3:
  python build_pcaps.py
The script uses the standard library only and writes local files; it sends no traffic.
See validation.txt for per-file SHA256 hashes and check results.
