# Endpoint forensics and detection validation

**Environment:** Log(N) Pacific simulated enterprise environment · Windows 10 Pro (build 19045)  
**Original evidence acquisition:** February 8–9, 2025  
**Retrospective analysis:** December 2026  
**Tools:** Microsoft Defender for Endpoint (MDE), Windows Security event logs, Defender Antivirus diagnostics, Python, python-evtx

## Executive summary

During my Log(N) Pacific internship, I collected two MDE investigation packages from a Windows endpoint. This retrospective case study uses those original artifacts to evaluate suspicious authentication activity, endpoint security controls and the limits of point-in-time forensic evidence.

The second package contains 19,100 Security event records, including all 3,147 records in the first package. Analysis identified 147 failed network logons from two distinct recorded source addresses. Neither address appears in a successful logon record in the available Security log. Defender Antivirus also recorded five EICAR test-file detections and four successful quarantine actions. A process snapshot contains a command consistent with an MDE detection test.

**Assessment:** The evidence supports suspicious credential probing and successful local antivirus test responses. It does not establish a successful intrusion or confirm delivery of a detection alert to the MDE portal.

**Provenance:** I acquired the original evidence in 2025. The analysis, evidence extraction scripts and report were developed with AI assistance in December 2026. This is not a reconstruction of a contemporaneous incident report. The original archives remain private.

## Evidence acquisition and scope

The collection summaries record 70 commands completed with zero reported errors in each package. Matching system identifiers, OS installation metadata and local group inventory support the conclusion that both packages came from the same endpoint. The Security log also retains 188 records under an earlier computer name, consistent with earlier image provisioning or system history.

| Measurement | Package 01 | Package 02 |
| --- | ---: | ---: |
| Collection start (UTC) | Feb 8, 22:21:40 | Feb 9, 17:10:59 |
| Collection end (UTC) | Feb 8, 22:22:18 | Feb 9, 17:11:37 |
| Security event records | 3,147 | 19,100 |
| Successful logons (4624) | 95 | 246 |
| Failed logons (4625) | 2 | 147 |
| Process snapshot rows | 108 | 112 |
| Prefetch files | 182 | 249 |
| Defender EICAR detections (1116) | 2 | 5 |
| Defender EICAR quarantines (1117) | 1 | 4 |

Both packages contain process, service, scheduled-task, startup, network, user and group, prefetch and Defender support artifacts. These are triage collections, not full disk or memory images. Some expected outputs are empty or incomplete despite successful command status. The Security.evtx files contain the usable Security log data; both plain-text Security.txt files are empty.

## Investigation methodology

1. Preserve the original archives. Calculate SHA-256 hashes before analysis.
2. Parse both Security.evtx files offline. Compare event identities using computer name, record ID, event ID and UTC timestamp. Check overlapping logon fields for consistency.
3. Group logon events by source, target account, logon type, authentication package and failure code. Compare failed and successful source addresses.
4. Correlate Security log findings with the network and process snapshots, scheduled tasks, service records and Defender diagnostic logs.
5. Export only selected fields. Replace source addresses, endpoint names and unique account names with consistent aliases. Deduplicate records across collections.

### Security log comparison

All 3,147 event identities from Package 01 occur in Package 02. Package 02 adds 15,953 records. The comparison prevents duplicate counting when calculating totals across the two packages.

The [event-count comparison](./evidence/security-event-counts.csv) includes every observed Security event ID. The [authentication evidence](./evidence/authentication-events.csv) contains all 393 unique logon events from the two logs.

## Finding 1: Suspicious network authentication

| Source | Target account | Failed logons | First failure (UTC) | Last failure (UTC) | Recorded successes from source |
| --- | --- | ---: | --- | --- | ---: |
| SRC-02 | Test | 2 | Feb 8, 22:09:21 | Feb 8, 22:09:25 | 0 |
| SRC-03 | Administrator | 145 | Feb 9, 00:20:45 | Feb 9, 02:44:49 | 0 |

All 147 failures share the following attributes:

- Event ID 4625 (failed logon).
- Logon type 3 (network).
- NTLM authentication.
- Status 0xC000006D (logon failure).
- Substatus 0xC0000064 (user name does not exist).

The repeated attempts against Administrator continued for approximately 2 hours and 24 minutes. The pattern is consistent with automated credential probing against nonexistent accounts. The evidence does not identify the operator, confirm password guessing or establish the targeted service. Logon type 3 alone is not sufficient to identify the activity as RDP.

The 246 successful logon events include 12 with a recorded source address, all associated with SRC-01 and a separate account (ACCOUNT-01). These include six network logons, three remote interactive logons and three unlocks. The first network snapshot also contains an RDP connection associated with SRC-01. This is consistent with lab access, but the authorization of that activity cannot be independently verified. The remaining successful logon events do not contain a source address.

**Confidence:** High in the recorded event counts and failure codes; moderate in the credential-probing interpretation. The absence of a matching success event is not proof that compromise did not occur.

## Finding 2: Defender Antivirus test responses

The collected Defender Operational event export contains five detections of `Virus:DOS/EICAR_Test_File` (1116) and four quarantine events (1117) after deduplication. Each quarantine record reports action status "No additional actions required" and error code 0x00000000.

| Defender evidence | Package 01 | New in Package 02 |
| --- | ---: | ---: |
| EICAR detections | 2 | 3 |
| Successful quarantine records | 1 | 3 |

One test file uses the name `big-malware.exe`, but Defender identifies its content as the EICAR test file. EICAR is a harmless antivirus test pattern, not active malware. The recovered [Defender event evidence](./evidence/defender-test-events.csv) demonstrates the local antivirus control's recorded response. The diagnostic detection log corroborates several of these records but differs in coverage.

The Defender export does not specify a time zone. Its timestamps are retained as printed and are not used to infer the exact order of activity relative to UTC Security events. These are detection and quarantine records, not counts of separate malware incidents.

**Confidence:** High that Defender recorded the test detections and successful quarantine actions. No claim of protection from a real malware infection follows from this test.

## Finding 3: Apparent MDE detection test

The first process snapshot contains a PowerShell process launched by cmd.exe. Its command references the `test-WDATP-test` directory, an `invoice.exe` target and a loopback address. This pattern is consistent with Microsoft's documented MDE detection test. The second snapshot does not contain this matching process. Neither package contains an invoice.exe Prefetch filename.

The command is evidence of an apparent test attempt, not proof that invoice.exe executed or that MDE generated an alert. The original MDE portal alert and device timeline are not available.

**Confidence:** Moderate that the process represents a detection test; outcome unverified.

## Additional triage

Package 02 contains 41 new service-installation events (4697) and eight new scheduled-task creation events (4698). The selected records include Defender, Windows Update and other Windows components. Defender diagnostic files also show an antivirus platform and engine update between the collections. These observations provide plausible administrative explanations for some configuration changes. Service and task creation alone do not demonstrate malicious persistence, and this analysis does not establish that all new activity was benign.

## Recommended follow-up

- Correlate failed logons with host firewall, remote access, identity and Azure network telemetry to identify the exposed service.
- Verify authorized access and restrict remote administration to approved management paths. Use appropriate network access controls and multifactor authentication where supported.
- Check the MDE device timeline and alert history to confirm the detection-test outcome.
- If compromise is suspected, preserve additional endpoint and network telemetry and acquire disk or memory evidence as appropriate.

These are proposed actions, not actions documented as completed during the original collection.

## Evidence and reproducibility

The public evidence consists of selected, sanitized CSVs. Full logs, original archives, unique system identifiers, real source addresses and raw command lines are excluded.

- [Acquisition summary](./evidence/acquisition-summary.csv)
- [Security event counts](./evidence/security-event-counts.csv)
- [Authentication events](./evidence/authentication-events.csv)
- [Defender test events](./evidence/defender-test-events.csv)
- [MDE test process counts](./evidence/edr-test-process.csv)

To verify the principal counts and comparisons using the published evidence (Python standard library only):

```bash
python verify_evidence.py
```

To independently regenerate the CSVs with authorized access to the original packages, extract the archives into private directories. Extract the Defender support CAB's MPOperationalEvents.txt into a `cab-selected` subdirectory in each package.

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python extract_event_evidence.py \
  "package01/Security Event Log/Security.evtx" \
  "package02/Security Event Log/Security.evtx" --output review-output
python extract_collection_evidence.py package01 package02 --output review-output
```

The extraction scripts produced the published CSVs from the original packages. The verifier checks consistency of the public extracts; it cannot authenticate or independently inspect the private originals.

Original archive SHA-256 (calculated during retrospective analysis; not contemporaneous chain-of-custody records):

| Archive | SHA-256 |
| --- | --- |
| Package 01 | `ba8c1cbacc9f10896e5256360d8ac16f3db5020745a87b7f263fc3a46b73cb86` |
| Package 02 | `b77013535fd4f563b8d180b7cee9c86e0799026a5f4dfd905ed7e0ce7ac9379e` |

## References

- Microsoft: [Collect an investigation package from a device](https://learn.microsoft.com/en-us/defender-endpoint/respond-machine-alerts)
- Microsoft: [Security event 4625 — An account failed to log on](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625)
- Microsoft: [Run a detection test on a newly onboarded MDE device](https://learn.microsoft.com/en-us/defender-endpoint/edr-detection)
- EICAR: [Anti-malware test file](https://www.eicar.org/download-anti-malware-testfile/?lang=en)
