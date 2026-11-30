# Lab 15 — Wireshark Network Traffic Analysis

**Completed:** 30 November 2026 | **Status:** Completed with guided coaching

## Objective and environment

Practice live packet capture, display filters, DNS correlation, TCP handshakes, directional traffic analysis and SOC incident reporting. Wireshark 4.6.10 and Npcap 1.89 were installed on the Windows host. Live capture used the physical Ethernet interface on the learner's own network. No attack was performed. The later incident is entirely fictional.

## Practical exercises and reference filters

| Display filter | Purpose |
| --- | --- |
| `ip.addr == 192.168.1.3` | Both directions involving the local IPv4 address |
| `ip.src == 192.168.1.3` | Outbound IPv4 packets from the host |
| `ip.src == 192.168.1.3 && tcp.dstport == 443` | Outbound TCP destination port 443 |
| `ip.src == 192.168.1.3 && udp.dstport == 443` | Outbound UDP destination port 443 |
| `udp.stream == 3` | Both directions of the selected UDP stream in this capture |
| `dns` | DNS messages |
| `tcp.flags.syn == 1` | SYN and SYN-ACK packets |
| `tcp.flags.syn == 1 && tcp.flags.ack == 0` | Initial TCP SYN attempts |
| `ip.src == 192.168.17.150 && tcp.flags.syn == 1 && tcp.flags.ack == 0` | Scoped SYN attempts in the fictional scenario |

Used Follow TCP Stream and Statistics > Conversations > IPv4. Clear the display filter and disable Limit to display filter for a full-capture comparison. A new capture was needed because the original contained no matching SYN packets; this does not prove that no connections existed.

## Observations and learning progression

- Live capture showed TCP, UDP, TLS and QUIC traffic. UDP is not inherently unencrypted; QUIC uses UDP and protected payloads.
- DNS query/response correlation used matching transaction IDs; the queried name and CNAME are distinct. Shared IP addresses and cached DNS limit attribution.
- A TCP handshake was identified (packets 127, 130 and 131, final ACK learner-reported). A handshake does not establish legitimacy.
- Conversation analysis distinguished total bytes, outbound bytes and inbound bytes. Highest total was 96 kB, highest outbound 41 kB (different conversations); the latter exchanged 169 packets. Learner initially confused inbound and outbound, then correctly identified highest packet count and inbound conversation. A further row-selection error remained.
- Large transfers alone do not prove exfiltration; the learner independently proposed an approved file transfer as an alternative.
- No malicious activity was established in the live capture. Raw captures and real remote IPs are omitted for privacy. Some packet details were reported during training rather than independently revalidated for this write-up.

## Simulated SOC investigation — ALT-1501

| Evidence | Finding |
| --- | --- |
| 01 | FIN-PC03 (192.168.17.150) sends SYN probes to nine ports on HR-PC01 (192.168.17.134) |
| 02 | SYN-ACK on 80, 135, 139, 443, 445; RST-ACK on 21, 22, 23; no observed response on 3389 |
| 03 | Source is a Finance workstation; no approved scan or maintenance identified |
| 04 | TCP handshake and data transmission from FIN-PC03:51234 to HR-PC01:445 |
| 05 | HR-PC01: four 4625 failures, 4624 successful Administrator network logon (type 3), 5140 C$ share access |
| 06 | FIN-PC03 suspicious PowerShell, scanning and outbound SMB; employee denies administrative activity |
| 07 | 5145 ReadData access checks targeting 23 employee files; 48 MB internal SMB HR-PC01 to FIN-PC03; 48 MB external HTTPS FIN-PC03 to unapproved 203.0.113.50; content unverified |
| 08 | Both endpoints isolated, credentials reset, destination blocked, evidence preserved; exposure assessment pending |

All evidence above is fictional; external IP is reserved for documentation.

## Original final report — learner submission (verbatim)

**Incident ID: ALT-1501**

**Incident classification: Confirmed network reconnaissance and Data Exfiltration**

**Severity: high**

**Incident status: Contained**

**Executive summary: A computer was reconned and attempted a 3 way handshake to its ports, which became successful. Network Reconnaissance became Data Exfiltration**

**Affected assets: PC01 and PC03**

**Indicators of compromise (IOCs): Malicious external IP, as well as powershell execution**

**Attack timeline: 23 files from pc01 were targeted, observed 48mb of data transferred internally to pc03 and the 48mp data was transferred externally without permission**

**Key investigative findings: external destination of files was discovered as well as the real target of exfiltration**

**Confirmed impact: cannot be verified**

**Suspected impact: Small to medium as data exfiltrated cannot be verified independently, however, pending data exposure, true count will be shown**

**Containment actions completed: pc03 and pc01 isolated with credentials reset and external destination ip blocked**

**Recommended next steps: Complete data exposure assessment to track scope of data exposure**

**Final analyst conclusion: Containment and isolation was successfully deployed as computers were secured, but still, data was exfiltrated**

## Coached revision — AI-assisted example

**Classification:** Unauthorized network reconnaissance and privileged access with suspected employee data exfiltration.

**Severity:** High. **Status:** Contained; investigation ongoing.

**Summary:** FIN-PC03 initiated unauthorized reconnaissance against HR-PC01, then established TCP communication on port 445. Four failed administrator authentications preceded a successful network logon and C$ share access. Subsequent file access checks and matching internal and external traffic volumes suggest possible employee data exfiltration; transferred content is not verified.

**Affected assets and indicators:** FIN-PC03 (192.168.17.150), HR-PC01 (192.168.17.134), HR-PC01\\Administrator, C$, TCP 445, suspicious PowerShell execution, external destination 203.0.113.50. These are investigation artifacts, not all inherently malicious IOCs.

**Timeline:** Reconnaissance → SMB connection → failed then successful privileged authentication → administrative share access → ReadData checks targeting 23 files → 48 MB internal SMB traffic → 48 MB outbound HTTPS traffic → containment.

**Confirmed impact:** Unauthorized privileged network access and administrative share access; unapproved outbound traffic.

**Suspected impact:** Employee records exposure, password guessing and possible further endpoint compromise. Initial compromise method and exact data exposure remain unknown. Event 5145 records an access check, not proof of successful file copying.

**Completed containment:** Both endpoints isolated, affected credentials reset, destination blocked, evidence preserved.

**Next steps:** Determine files actually accessed/transferred; investigate initial compromise and credential acquisition; hunt for persistence and additional affected hosts; coordinate privacy assessment; verify eradication before recovery.

**Conclusion:** High severity remains appropriate under the exercise rubric despite containment. Employee data exfiltration is suspected, not confirmed. Resolution and eradication remain unverified.

## Qualitative competency assessment

| Competency | Assessment |
| --- | --- |
| Live capture | Independent |
| Display filters | Developing |
| TCP/UDP and DNS analysis | Developing |
| TCP handshake analysis | Independent |
| Traffic volume and direction | Developing |
| Reconnaissance detection | Independent |
| Authentication correlation | Developing |
| Severity and containment assessment | Independent at relevant checkpoints |
| Incident reporting | Developing |

These are informal AI coaching judgments, not certification or independent professional assessment. Feedback was provided between checkpoints. The learner correctly withheld a confirmed exfiltration conclusion during the final checkpoint but contradicted that finding in the final report. Source/destination identification improved after repeated corrections. The final report retained High severity after coaching on the difference between severity and containment.

## Next development priorities

Maintain a running evidence register with confirmed facts, suspicions and unknowns. Verify row, column, direction and scope before extracting values; cross-check final report statements against the register. Open-book filters are acceptable; accuracy matters more than memorization.

**Next:** Lab 16 — Splunk Enterprise.
