# Lab 14 — Phishing Email and Identity Compromise Investigation

**Date:** November 29, 2026 | **Incident:** INC-0014 / ALT-1401

## Scope and objectives

Guided fictional SOC exercise covering email triage, SPF/DKIM/DMARC, URL and HTML attachment analysis, identity compromise, MFA fatigue, mailbox audit logs, incident correlation, containment and reporting. All telemetry, scans, identities and actions are simulated; no live tools, VMs, malicious sites or production systems were accessed. Reserved example domains and documentation IPs are used. Feedback was provided between checkpoints.

## Evidence and timeline (PHT)

| Time | Evidence |
|---|---|
| 13:10:22 | Anna normal sign-in, 192.0.2.15 |
| ~13:38 | Anna submits credentials to fake Microsoft login |
| 13:39:02 / 18 / 35 | Three failed MFA attempts from 203.0.113.91 |
| 13:40:12 | Successful Exchange Online sign-in, unfamiliar device, push approved |
| 13:40:15 / 48 | Mailbox and inbox access |
| 13:41:22 | Unauthorized forwarding rule created |
| 13:41:50 | Phishing sent to 12 internal recipients |
| 13:42 | Anna reports email |
| 14:15 update | Anna contained; Mark exposed; seven external forwards confirmed |
| 14:45 update | Both accounts contained; recovery and exposure assessment pending |

Email subject: URGENT: Microsoft 365 Password Expiration Notice. Threat of suspension within 30 minutes. From support@m365-security-update.example; Reply-To helpdesk@account-verify.example; Return-Path bounce@mailer.example. SPF fail, DKIM none, DMARC fail. Simulated reputation: 22/70 vendors flagged URL, domain age two days, HTTPS, fake login form. HTML attachment 24 KB, JavaScript and redirect to same URL; no malware installation observed. Anna confirmed credential submission and mistaken approval after denying earlier pushes. Mark denied four suspicious MFA requests; no unauthorized successful login detected. Of 12 internal recipients, three clicked and one (Mark) submitted credentials. Seven messages containing sensitive HR and employee personal information were forwarded externally.

## Checkpoints — original learner answers and coaching

### 1 — Initial triage
Original answers (in order):
1. Phishing email
2. Low, if not clicked.
3. Rushing the receiver with fake news/timers to coax him/her to click the link
4. I'd investigate the link attached.
5. Do not click the email and let SOC team check it first

Feedback: recognized urgency and safe handling independently. Medium under exercise rubric because interaction unknown. Examine headers, attachment, recipients and interaction as well as URL.

### 2 — Email authentication
1. It's not authorized to send mail for the envelope sender's domain
2. no cryptographic signature
3. having SPF and DKIM fail means it's not aligned from domain
4. Not aligned to a single email address and goes through many email address.
5. No as long as she has not clicked the link and no action was done on her end on the email

Feedback: understood authentication fundamentals after instruction. DKIM none differs from fail; DMARC requires at least one passing aligned mechanism. Different header domains are not inherently malicious. Clicking alone does not prove compromise.

### 3 — Credential exposure
1. Confirmed Phishing email
2. It was low awhile ago but now that she confirmed entering her credentials, moving this up to Medium
3. She actually input her credentials in the phishing email and was reverted back to a normal login page, indicating credentials were successfully harvested
4. Isolate her computer and email from the network and system before it infects the whole network
5. authentication logs, IP address from the outside trying to access her account
6. No, as the code will be sent to her email which the hacker has access to now

Feedback: High under exercise rubric; confirmed submission, attacker receipt not independently verified at this stage. Prioritize identity containment with IAM/L2, not automatic endpoint isolation. MFA method and mailbox access were not yet established. Authentication log selection was appropriate.

### 4 — Account takeover
1. Confirmed credential harvesting and access.
2. Critical
3. Authenticator Push Notification
4. Approval of Anna without explicit authorization from her.
5. Isolate the account immediately
6. Check the 12 internal recepients while alerting the lead and SOC L2 as well of this development
7. Not yet as no data or alert has been provided, and with immediate containment, we can limit the damage HOWEVER, this is all pending investigation

Feedback: High at this stage under rubric; MFA fatigue (MITRE ATT&CK T1621) is the technique, push is the method. Correlate unfamiliar successful sign-in, user statement and unauthorized mailbox actions. Correctly shifted to identity containment, expanded scope and withheld exfiltration conclusion.

### 5 — Scope and response
1. Phishing email which lead to data exfiltration
2. High but now its critical for me as sensitive information was forwarded outside.
3. 1 account was confirmed to submit the credentials
4. Be very wary of the push notifications being sent and not be affected by MFA Fatigue.
5. yes! Sensitive information was sent externally specifically HR info and personal info
6. Anna's case is the root cause but Mark was able to fend off MFA Fatigue
7. Since her account has been disabled and sessions revoked, yes.

Feedback: Critical justified by confirmed sensitive data loss in this exercise. Cumulative scope is two exposed accounts, one takeover. Mark needs account containment despite denied MFA. One correlated incident; Anna is initial known victim, not root cause. Keep open pending full containment, investigation and recovery.

### 6 — Final report (original learner response)

- **Incident classification:** Credential Phishing resulting in account takeover, internal phishing propagation and confirmed data exfiltration
- **Final severity and justification:** Critical - sensitive information was harvested
- **Incident status:** 80% contained following data exposure assessment which is ongoing and recovery of account which is pending
- **Executive summary:** At 13:42 PHT, Anna received a Phishing email and clicked it because she thought her password was expiring. Received several notifications to approve and on the 5th one, approved the log in notif which resulted to her account being compromised; forwarding rule was created and outbound email sent to 12 internal recepients. Mark's account was also affected as his password was exposed, resulting to both of their accounts being closed while internal documents being sent externally
- **Affected accounts and scope:** Anna and Mark's account was affected.
- **Indicators of compromise (IOCs):** Network-based malicious links sent
- **Confirmed data loss:** HR Sensitive information and Employee Personal information
- **Completed containment actions:** Both Anna and Mark's account has been disabled, passwords reset, sessions revoked, malicious forwarding rule removed as well as phishing emails were quarantined, domain blocked and privacy/compliance notification sent.
- **Outstanding risks and pending actions:** Full Data Exposure assessment is still on going and account recovery is pending
- **Recommended preventive measures:** Avoid clicking emails coming from suspected sources, if in doubt, report the email as phishing or contact your SOC

Feedback: improved structure and retained open investigation. Avoid unsupported percentages; 13:42 is report time, fourth recorded MFA attempt succeeded, accounts disabled not deleted. Quantify scope and list actual indicators. Include technical controls alongside awareness.

## Coached final report (assisted revision)

**Classification:** Credential phishing resulting in account takeover, internal phishing propagation and confirmed sensitive data exfiltration.

**Severity:** Critical under the exercise rubric, due to confirmed unauthorized access and external transmission of sensitive information. Real-world severity depends on organizational policy.

**Status:** Open — containment actions completed as reported; validation, recovery and full exposure assessment pending. Owner: SOC L2 / Incident Response.

Anna reported a suspicious email at 13:42 PHT after submitting credentials around 13:38. Unauthorized Exchange Online access succeeded at 13:40:12 following repeated MFA prompts. The compromised mailbox was used to create an external forwarding rule and send phishing emails to 12 internal recipients. Mark submitted credentials but denied all four suspicious MFA requests; no unauthorized successful sign-in detected for Mark. Message trace confirmed seven externally forwarded messages containing sensitive HR and employee personal information.

**Scope:** Two credential exposures (Anna and Mark), one confirmed takeover (Anna), 12 secondary recipients, three clicks, one secondary credential submission, seven forwarded emails. No additional takeovers or endpoint malware detected to date; absence of detection is not proof of absence.

### Indicators and associated observables

| Type | Value |
|---|---|
| Phishing domain | m365-security-update[.]example |
| URL | hxxps://m365-security-update[.]example/verify |
| Sending IP | 203.0.113.78 |
| Hosting IP | 198.51.100.42 |
| Unauthorized sign-in IP | 203.0.113.91 |
| Sender | support@m365-security-update.example |
| Attachment | Account_Verification.html |
| External forwarding destination | archive@external-mail.example |

All fictional; associated observables require confidence assessment before real-world blocking. No attachment hash supplied.

**Completed:** Both accounts disabled, passwords reset, sessions revoked, MFA registrations reviewed (no unauthorized registrations found), forwarding rule removed, phishing messages quarantined, domain blocked, privacy/compliance notified.

**Pending:** Full exposure assessment, containment validation, monitoring for further compromise, authorized account recovery and closure. Coordinate with L2/IR and privacy/compliance.

**Prevention:** Phishing-resistant MFA, restrict external forwarding, strengthen email filtering/authentication, monitor unusual sign-ins and mailbox rule creation, targeted awareness.

## Learning progression

| Area | Observed progression / next step |
|---|---|
| Email authentication | Correct core interpretation after instruction; practice alignment scenarios |
| Identity containment | Shifted from endpoint isolation to account containment after feedback; apply consistently to secondary victims |
| Exfiltration | Withheld conclusion until message trace confirmed external transmission |
| Severity | Adjusted to Critical when sensitive data loss confirmed; use explicit impact rubric |
| Scope | Included both identities in final report after missing cumulative count; maintain running ledger |
| Closure | Final report retained pending recovery and assessment after earlier premature closure |
| Reporting | More structured final report; improve timestamps, exact counts, searchable indicators and technical controls |

Qualitative coaching: independently demonstrated at relevant checkpoints phishing identification, authentication interpretation, log selection, escalation and evidence-based exfiltration assessment. Developing: severity consistency, identity containment specificity, cumulative scope, IOC documentation and technical reporting. These are subjective guided-training observations, not independent certification or production experience.

**Next practice:** Maintain an evidence ledger, use exact timestamps and counts, distinguish exposure from takeover and containment from closure, and complete a final evidence-to-report verification pass.
