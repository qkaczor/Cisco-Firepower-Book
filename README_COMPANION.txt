CISCO FIREPOWER — COMPANION LAB RESOURCES
Companion Lab Resources v1.0 | Part II | 6.4.x Legacy Edition

START HERE
1. Extract the entire archive. Open resources/Packet_Analysis_Viewer.html in a local browser. It contains all 23 captures, decoded summaries, a text filter, frame details and raw hex/ASCII; it is a limited teaching decoder, not Wireshark.
2. For full protocol dissection open the individual .pcap files in Wireshark. The book's figure_manifest.json records exactly which file and frame each of the 15 figures depicts. Use the specified display filter.
3. The Lab-06, Lab-09 and Lab-12 directories contain the original previously delivered resources. Preserve the capture/key-log pairs for TLS. Do not mix key logs between sessions.
4. The new Lab-05, Lab-11, Lab-16 and Lab-17 fixtures illustrate routing, file identification, encrypted ESP and loss measurement. No real FTD/FMC device was used. Lab 18 reuses the Lab 6 missing-return pair. ESP keys and TLS secrets are lab-only; never use them in production. No live malicious domains, real malware, or real device credentials are included.
5. Lab-19-20-Automation contains read-only API inventory and offline comparison scripts. Read the book before running against a live lab. Use a trusted CA and an authorised API account.

GENERATORS (optional)
The PCAPs and viewer are ready to use. No generator is needed to read the book. Python dependencies for the new generators: cryptography, dnspython, Pillow. The print-image generator uses Linux DejaVu font paths; adapt paths for another operating system. Run build_extra.py from the archive root to regenerate six new deterministic fixtures, then packet_views.py to regenerate views. Existing module generators are included in their own folders; TLS session generation produces fresh cryptographic values, so preserve the shipped PCAP/key-log pairs. The original generators' README files describe their own prerequisites.

See resources/REVIEW_VALIDATION.txt and SHA256SUMS.txt. Download the materials from the official companion repository.

Package notes: print views and HTML palette aligned with the book; Python listings reformatted for print without semantic changes. The PCAP files and selected frames are unchanged.
