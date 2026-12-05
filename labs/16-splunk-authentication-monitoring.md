# Lab 16 — Splunk Authentication Monitoring and Detection Engineering

**Period:** December 1–6, 2026 (Philippine time)
**Status:** Dashboard implementation and controlled validation completed; original failure mechanisms not fully established.
**Scope:** Authorized isolated home lab, guided practical training. Splunk Enterprise Search & Reporting, not Splunk Enterprise Security or production SOC experience.

## Objectives

Deploy a second SIEM, verify Windows Security telemetry, practice SPL, configure scheduled detection and build an authentication dashboard. Apply evidence-based troubleshooting and independently document findings.

## Infrastructure and security checks

- VMware Workstation Pro; Ubuntu Server SPLUNK-SRV01 (8 GB RAM, 2 vCPUs after troubleshooting, 60 GB virtual disk, NAT).
- Initial Ubuntu boots showed CPU stalls, emergency mode and failed services. Service restarts restored functionality temporarily.
- Backed up three VMs before upgrading VMware from 17.0.0 to 26H1u1. Recursive file SHA-256 manifests matched according to the learner's checks; restore testing was not performed.
- After the upgrade and host restart, repeated boots showed no failed services or CPU stalls in the inspected logs. The old hypervisor was a suspected contributor, not a proven sole cause.
- Installed Splunk Enterprise 10.6.2.5 using the Linux AMD64 Debian package; SHA-512 comparison was reported successful before and after transfer.
- Configured systemd startup under the dedicated splunk account. Verified service state, process ownership, web access and TCP receiving listener separately.

### Command reference

| Command | Purpose |
| --- | --- |
| `systemctl --failed` | Identify failed systemd units |
| `journalctl -k -b` | Inspect current boot kernel messages |
| `sha512sum <package>` | Verify package integrity against trusted checksum |
| `sudo dpkg -i <package.deb>` | Install Splunk package |
| `sudo -u splunk /opt/splunk/bin/splunk start --accept-license` | Start Splunk under dedicated account |
| `sudo /opt/splunk/bin/splunk enable boot-start -systemd-managed 1 -user splunk` | Configure systemd startup |
| `systemctl cat Splunkd.service` | Inspect service configuration |
| `systemctl is-enabled Splunkd.service` | Verify boot startup configuration |
| `systemctl is-active Splunkd.service` | Verify service state |
| `ps -eo user,pid,ppid,comm` | Inspect process ownership |
| `ip -br addr` | Identify current interface addresses |
| `ss -lntp` | Inspect TCP listeners |
| `Test-NetConnection <SIEM-IP> -Port 9997` | Verify endpoint-to-receiver connectivity |
| `Get-FileHash <package> -Algorithm SHA512` | Verify Windows package integrity |
| `Get-AuthenticodeSignature <package>` | Inspect signing status |
| `icacls "C:\Program Files"` | Inspect directory ACLs |
| `Get-Acl "C:\Program Files"` | Inspect ownership and inheritance |
| `msiexec.exe /i "<package>" /L*v "<logfile>"` | Collect verbose installer diagnostics |

Web interface was verified on port 8000 and receiving listener on TCP 9997. Connectivity alone did not establish ingestion.

## Universal Forwarder installation investigation

The Windows forwarder package was checked for hash and signature validity. VMware Tools installation restored file transfer to the domain controller. The installer repeatedly warned that non-administrators could write to the installation directory or a parent folder, presenting a potential privilege escalation risk.

Investigated elevated execution, directory ACLs, inheritance, owners, alternate and pre-created installation paths, effective access for a standard lab user, verbose MSI logs and Process Monitor. No system ACL weakening was required for these diagnostic steps. A standard user's denied write access did not prove all non-administrators lacked write access. A successful QuerySecurityFile operation proved retrieval of security information, not that permissions were safe. A temporary MSI module appeared in the call stack; its exact relationship to the warning was not established.

The original DC installer warning remained unresolved in the recorded investigation. Subsequent dashboard evidence identifies the reporting host as WIN-E80G02SELAT, not AD-DC01. The exact later forwarder installation steps are not reconstructed here because the available evidence does not establish them. Successful Windows event ingestion is independently demonstrated by subsequent Splunk search results.

## SPL and dashboard

Dashboard: **SOC - Windows Authentication Monitoring**, Dashboard Studio, grid layout, dark theme, global Last 24 hours.

| Panel | Purpose |
| --- | --- |
| Total Successful Logons | Count Event 4624 records |
| Total Failed Logons | Count Event 4625 records |
| Monitored Endpoints | Distinct reporting host values, not current agent health |
| Authentication Activity Over Time | Successful and failed events per five-minute interval |
| Failed Logons by Account | Aggregate failures by extracted target account |
| Potential Brute-Force Activity | Recent qualifying host/account groups |

### SPL reference

The following KPI and detection queries reflect the exercised logic; the timeline and account aggregation examples are reproducible reference queries rather than exported dashboard JSON.

```spl
index=* source="WinEventLog:Security" EventCode=4624
| stats count as Successful_Logons
```

```spl
index=* source="WinEventLog:Security" EventCode=4625
| stats count as Failed_Logons
```

```spl
index=* source="WinEventLog:Security"
| stats dc(host) as Monitored_Endpoints
```

```spl
index=* source="WinEventLog:Security" (EventCode=4624 OR EventCode=4625)
| eval Authentication_Result=if(EventCode=4624,"Successful","Failed")
| timechart span=5m count by Authentication_Result
```

```spl
index=* source="WinEventLog:Security" EventCode=4625
| eval Target_Account=mvindex(Account_Name,1)
| eval Target_Account=coalesce(Target_Account,"UNKNOWN")
| stats count as Failed_Attempts by Target_Account
| sort - Failed_Attempts
```

Final validated detection:

```spl
index=* source="WinEventLog:Security" EventCode=4625 earliest=-5m latest=now
| eval Target_Account=mvindex(Account_Name,1)
| eval Target_Account=coalesce(Target_Account,"UNKNOWN")
| stats count as Failed_Attempts by host Target_Account
| where Failed_Attempts >= 5
| sort - Failed_Attempts
```

- `mvindex`: selects the second extracted account value in the tested event format; validate against raw events before reuse.
- `coalesce`: retains missing account values under UNKNOWN; unrelated missing identities may be grouped together.
- `stats`: counts events by host/account; result rows are not individual events.
- `where`: retains qualifying groups.
- `earliest/latest`: explicit rolling search bounds.
- Lab-wide index wildcard is convenient for discovery; use a scoped index in a deployed environment.

Scheduled alert **SOC - Potential Brute Force** was enabled, private, owned by socadmin, cron scheduled, trigger condition Number of Results > 0, action Add to Triggered Alerts. Screenshot showed a trigger history entry at 2026-12-04 18:41:00 UTC. Exact cron expression and alert result contents are not established here. Dashboard refresh is separate from scheduled alert execution.

## Dashboard troubleshooting evidence

Times below are displayed Splunk search times, not assumed Philippine local time.

| Evidence | Observation | Interpretation |
| --- | --- | --- |
| D01 | Historical failures increased 11 to 16; detection table empty | Ingestion visible, live detection output missing |
| D02 | 15-minute search at 16:46 on Dec 5 returned zero events | Earlier test outside that window |
| D03 | Two-hour search returned five 4625 events at 15:43:34.894–15:43:42.378, SOC-Test, WIN-E80G02SELAT | Five events over 7.484 seconds |
| D04 | Absolute 15:42–15:47 search returned five events and one qualifying row | Historical detection logic validated |
| D05 | Dashboard with historical SPL and 5 minute window selector remained empty | Configuration discrepancy observed |
| D06 | Standalone search with Last 24 hours selector returned one row of five | Historical result reproduced |
| D07 | Dashboard selector changed to Last 24 hours, absolute SPL retained; table displayed one row of five | Historical visualization validated |
| D08 | Restored earliest=-5m latest=now, retained Static Last 24 hours, refresh 60 seconds, sampling 1:1 | Controlled remediation configuration |
| D09 | Fresh controlled test: account bar 21, detection table one row, five failures | Positive test passed |
| D10 | After expiry: account bar 21, table empty; tooltip "No search results returned" | Negative test passed for observed scenario |

Historical replay bounds: `earliest="12/05/2026:15:42:00" latest="12/05/2026:15:47:00"`.

Final data source selector is **Static — Last 24 hours**, not five minutes. Explicit SPL modifiers define the intended five-minute detection lookback. The successful configuration was validated, but the precise mechanism of the original live failure was not established. Zero qualifying rows do not establish absence of malicious activity. A successful logon is not necessarily legitimate. Distinct hosts with historical events do not prove current forwarding health.

## Independent documentation — original learner submission (verbatim)

- **Issue encountered: data not showing in potential brute force chart**
- **Expected behavior: data should show given the SPL query we provided**
- **Observed behavior: in search the SPL query is working as intended, but on the chart it's not showing data**
- **Troubleshooting performed: changed SPL query to set date from 5 minutes**
- **Confirmed findings: data showed with set date and changed to 24 hours roll time**
- **Root cause status: original failure not confirmed**
- **Remediation applied: changed to 24 hours then returned to 5 minutes**
- **Post-remediation validation: data showed and after 5 minutes, showed a negative test indicating experiment was successful**
- **Final status: Negative test success, and data was showing once it was returned back to 5 minutes roll time, but original issue remains unconfirmed**

## Independent revision after feedback (verbatim)

- **Issue encountered: data not showing in potential brute force activity**
- **Expected behavior: data appearing in Potential Brute Force Activity given the SPL query we provided**
- **Observed behavior: in search the SPL query is working as intended, but in Potential Brute Force Activity  it's not showing data**
- **Troubleshooting performed: changed SPL query to 12/05/2026:15:42:00" latest="12/05/2026:15:47:00" from 5 minutes in the SPL query**
- **Confirmed findings: data showed with set date and changed to 24 hours roll time**
- **Root cause status: original failure not confirmed**
- **Remediation applied: changed  earliest="12/05/2026:15:42:00" latest="12/05/2026:15:47:00" to its original SPL query**
- **Post-remediation validation: data showed and after 5 minutes showing the failed logins from soc test amounting to 5 and, showed a negative test indicating experiment was successful**
- **Final status: Negative test success, and data was showing once it was returned back to 5 minutes roll time. However, original operational issue remains unresolved**

## AI-coached final report

**Issue encountered:** Potential Brute-Force Activity table did not display qualifying results following a controlled failed authentication simulation.

**Expected behavior:** Display host/account groups with at least five Event 4625 records within a rolling five-minute window.

**Observed behavior:** Historical failed logon count increased from 11 to 16 while the detection table remained empty.

**Troubleshooting performed:** Compared 15-minute and two-hour searches, identified five events, replayed the absolute five-minute historical interval, compared standalone and dashboard results, and tested the data source time-range selector.

**Confirmed findings:** Historical search returned one qualifying row with five failures against SOC-Test on WIN-E80G02SELAT. Dashboard displayed the same result after selecting Last 24 hours while retaining absolute timestamps.

**Root cause status:** Time-range configuration affected observed output during troubleshooting; exact underlying cause of original live failure unconfirmed.

**Remediation applied:** Static Last 24 hours selector; SPL earliest=-5m latest=now; refresh 60 seconds; threshold >=5; sampling 1:1.

**Post-remediation validation:** Positive test displayed one row with five failures; historical account count increased from 16 to 21. After expiry, zero rows displayed while historical count remained 21. Tooltip explicitly reported "No search results returned."

**Final status:** Operational issue resolved for tested scenario; positive and negative tests passed. Original root cause unconfirmed.

## Analyst development

Informal qualitative coaching, not independent certification. Checkpoints showed independent understanding of event counts versus grouped results, distinct host counts, historical versus live detection, and the need for post-remediation testing. Report structure and avoidance of unsupported causal conclusions were assessed Independent. Factual accuracy, technical precision, evidence traceability, completeness and internal consistency remained Developing. The revision improved timestamp and count detail but incorrectly labeled the operational issue unresolved.

Next priorities: maintain live evidence notes, verify configuration values before writing, distinguish root cause from operational status, and perform independent report review. Preserve original and coached work separately.

## Limitations and lessons

- Signature validity does not prove software is safe or functional; hash equality does not prove a trusted publisher.
- Service status, network reachability, ingestion, detection, alert execution and visualization are distinct verification stages.
- No actual malicious compromise was established. The threshold is a lab heuristic, not comprehensive brute-force coverage.
- Raw logs, packet captures, installer traces, credentials and screenshots are not published here. Evidence tables summarize observed screenshots and learner-reported checks; intermediate installation details unavailable in the record are explicitly omitted.
- Next planned labs: Microsoft Sentinel/KQL and independent investigation.

**Investigate carefully. Document precisely. Verify independently.**
