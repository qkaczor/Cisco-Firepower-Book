# Cisco Firepower — Study & Hands-on Lab Guide

**Companion Lab Resources | Version 1.0**  
**Piotr Kaczor, CCIE #24301 (Routing & Switching / Service Provider)**

> Learn the technology, not just the interface.

This repository accompanies the author's independent technical book on Cisco Firepower Threat Defense (FTD) and Firepower Management Center (FMC). The book grew out of the author's five-day training course based on releases 6.3–6.4, with selected original screenshots from 6.2.3 and discussion of newer technology in 7.x and 10.x. It is designed for junior and mid-level network and security engineers with CCNA- or CCNP-level knowledge.

## Start here

1. Select **Code → Download ZIP** on the repository page and extract the archive locally.
2. Open [Packet Analysis Viewer](resources/Packet_Analysis_Viewer.html) from the extracted directory in your browser. The viewer is an offline teaching decoder, not a replacement for Wireshark. If GitHub displays the HTML source, download it and open the local file instead.
3. Open the corresponding PCAP files in Wireshark for protocol analysis. The book explains the exercises and display filters. Keep matching TLS capture/key-log pairs together.
4. See [SHA256SUMS.txt](SHA256SUMS.txt) for file integrity and [the validation record](resources/REVIEW_VALIDATION.txt) for the scope of offline verification.

## Resources by laboratory

| Lab | Topic | Resources |
| --- | --- | --- |
| 05 | Routing, OSPF and BGP | [Packet captures](resources/Lab-05-Routing/) |
| 06 | NAT/PAT and troubleshooting | [Paired captures and instructions](resources/Lab-06-NAT-PAT/) |
| 09 | DNS policy, DoT and DoH | [Captures, lists and test zone](resources/Lab-09-DNS-Policy/) |
| 11 | File inspection | [File signatures, hashes and HTTP capture](resources/Lab-11-File-Inspection/) |
| 12 | Application identification and TLS | [Captures and instructions](resources/Lab-12-Application-Matching/) |
| 16 | IPsec site-to-site VPN | [ICMP and ESP fixtures](resources/Lab-16-IPsec-VPN/) |
| 17 | High availability | [Traffic-gap capture](resources/Lab-17-High-Availability/) |
| 18 | Troubleshooting | [Missing-return capture pair (Lab 06)](resources/Lab-06-NAT-PAT/pcaps/) |
| 19–20 | FMC REST API and configuration audit | [Python scripts, mock test and sample inventories](resources/Lab-19-20-Automation/) |

Additional materials: [15 Packet Analysis Views and figure manifest](resources/Packet-Analysis-Views/), [errata and updates](ERRATA.md), [optional generator instructions](README_COMPANION.txt).

## Safety and scope

The 23 PCAP files are synthetic educational fixtures, not captures from actual Cisco appliances. TLS records in the relevant exercises were produced using real cryptographic exchanges in a controlled environment. Included TLS secrets and ESP keys apply only to the supplied training fixtures; never use them in production. No replay or live attack traffic is required. The optional generators write local teaching assets. The FMC inventory script requires an authorised lab account and trusted HTTPS; the offline mock and inventory comparison need no live FMC. Do not publish real inventory exports or credentials.

The original book is a legacy edition with selected modern technology discussions; release-specific features and UI layouts vary. Use the documentation for your exact deployment. Live Wireshark/FTD/FMC and reader-specific browser verification are outside the publication validation scope.

## Copyright and independence

Copyright © 2026 Piotr Kaczor. See [LICENSE.md](LICENSE.md) for permitted educational use. This repository does not contain the full book, Cisco software images or licences. It is an independent publication, not sponsored, endorsed or affiliated with Cisco Systems, Inc. Cisco and other third-party marks belong to their respective owners.
