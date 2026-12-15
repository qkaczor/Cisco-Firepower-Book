CISCO FIREPOWER — PART II / LAB 9 — DNS POLICY
Companion PCAP Training Pack V1 | Offline synthetic Ethernet/IP transport, actual TLS via OpenSSL MemoryBIO.
No capture from an FTD appliance; policy outcomes are illustrations. No packets are sent by the generator.

1. Extract the archive. Open pcaps/A_baseline_dns.pcap in Wireshark; inspect DNS transaction IDs, A/AAAA, TTL, and RCODE 3.
2. Compare pcaps/B_policy_inside.pcap and B_policy_outside.pcap. Only portal.lab.test and monitor.lab.test appear on both links. blocked.lab.test yields illustrative NXDOMAIN; drop.lab.test is retried and unanswered; sinkhole.lab.test returns IPv4 and IPv6 sinkhole addresses. The monitor event is not encoded in packets. No follow-on sinkhole session is included.
3. Open C_DoT.pcap (TCP 853) or D_DoH.pcap (TCP 443). Inspect TLS without keys. In Preferences > Protocols > TLS, select the matching DoT_keys.log or DoH_keys.log as the TLS secrets file, then reload. Use Follow TLS Stream or Decode As if needed. DoH uses HTTP/1.1 POST with application/dns-message. Use the supplied training keys only and reset the preference after the exercise.
4. dns_lists/ contains one reserved .test name per file for authorised isolated lab use. The example BIND-style zone is optional; adapt resolver address, routing and zone setup to the POD. No real malicious domain is included. Use the companion written lab for configuration and restoration instructions.
5. To regenerate (optional): Python 3 with dnspython installed and openssl executable on PATH. Run python build_pcaps.py. DNS UDP PCAPs are deterministic; TLS fixtures and their matching key logs are regenerated together and intentionally differ each time. The generator creates no network connections. See validation.txt for per-file SHA-256 and checks.

Live Wireshark/TShark and appliance verification are outside the publication validation scope. The TLS sessions use a temporary self-signed certificate trusted by the local client; the certificate/private key are not needed to decrypt the captures with the included session secrets. Keep regenerated key logs paired with regenerated captures.
