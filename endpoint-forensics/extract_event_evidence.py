#!/usr/bin/env python3
"""Reproduce the sanitized Security log evidence from two private EVTX files.

Read-only analysis. The original files, IP addresses, computer names, account
names and raw XML are not exported. Source labels preserve equality within
this pair of acquisitions; the original identifier mappings are not exported.
"""
import argparse
import csv
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
import re
import xml.etree.ElementTree as ET

from Evtx.Evtx import Evtx

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
LOGON_IDS = {4624, 4625}
LOGON_TYPES = {"0", "2", "3", "4", "5", "7", "8", "9", "10", "11", "12", "13"}
AUTH_PACKAGES = {"ntlm": "NTLM", "negotiate": "Negotiate", "kerberos": "Kerberos"}
STANDARD_ACCOUNTS = {"administrator": "Administrator", "test": "Test",
                     "system": "SYSTEM", "local service": "LOCAL SERVICE",
                     "network service": "NETWORK SERVICE"}


def parse_log(path):
    records = {}
    with Evtx(str(path)) as log:
        for record in log.records():
            root = ET.fromstring(record.xml())
            system = root.find("e:System", NS)
            event_id = int(system.findtext("e:EventID", namespaces=NS))
            time_raw = system.find("e:TimeCreated", NS).attrib["SystemTime"]
            timestamp = datetime.fromisoformat(time_raw.replace("Z", "+00:00"))
            timestamp = timestamp.astimezone(timezone.utc).isoformat(timespec="microseconds")
            number = int(system.findtext("e:EventRecordID", namespaces=NS))
            computer = system.findtext("e:Computer", namespaces=NS).casefold()
            key = (computer, number, event_id, timestamp)
            if key in records:
                raise ValueError("Duplicate event identity within source log.")
            payload = {d.attrib.get("Name", ""): (d.text or "")
                       for d in root.findall("e:EventData/e:Data", NS)} if event_id in LOGON_IDS else {}
            # Compare event identity plus selected logon fields, not sensitive raw XML.
            records[key] = payload
    return records


def safe_code(value):
    return value.lower() if re.fullmatch(r"0x[0-9a-fA-F]{1,8}", value or "") else ""


def alias(mapping, value, prefix):
    if value not in mapping:
        mapping[value] = f"{prefix}-{len(mapping)+1:02}"
    return mapping[value]


def write_csv(path, header, rows):
    with path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file, lineterminator="\n")
        writer.writerow(header)
        writer.writerows(rows)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("package01_evtx", type=Path)
    p.add_argument("package02_evtx", type=Path)
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()

    with ProcessPoolExecutor(max_workers=2) as pool:
        first, second = pool.map(parse_log, [args.package01_evtx, args.package02_evtx])
    overlap = first.keys() & second.keys()
    if any(first[k] != second[k] for k in overlap):
        raise ValueError("Overlapping logon records have inconsistent EventData.")

    merged = {**first, **second}
    c1, c2 = (Counter(k[2] for k in group) for group in (first, second))
    cn = Counter(k[2] for k in second.keys() - first.keys())
    co = Counter(k[2] for k in overlap)
    args.output.mkdir(parents=True, exist_ok=True)
    write_csv(args.output / "security-event-counts.csv",
              ["event_id", "package_01", "package_02", "overlap", "new_in_package_02"],
              [[eid, c1[eid], c2[eid], co[eid], cn[eid]] for eid in sorted(c1.keys() | c2.keys())])

    hosts, sources, accounts = {}, {}, {}
    rows = []
    # Record order, not chronological sorting, sets consistent pseudonyms.
    for key, payload in sorted(merged.items(), key=lambda kv: (kv[0][1], kv[0][3], kv[0][0])):
        computer, number, event_id, timestamp = key
        host = alias(hosts, computer, "HOST")
        if event_id not in LOGON_IDS:
            continue
        ip = payload.get("IpAddress", "").strip().casefold()
        if ip in {"", "-", "::", "0.0.0.0"}:
            source = "NOT_RECORDED"
        elif ip in {"127.0.0.1", "::1"}:
            source = "LOOPBACK"
        else:
            source = alias(sources, ip, "SRC")
        raw_account = payload.get("TargetUserName", "").strip().casefold()
        if raw_account in STANDARD_ACCOUNTS:
            account = STANDARD_ACCOUNTS[raw_account]
        elif re.fullmatch(r"(dwm|umfd)-\d+", raw_account):
            account = raw_account.upper()
        elif raw_account in {"", "-"}:
            account = "NOT_RECORDED"
        else:
            account = alias(accounts, raw_account, "ACCOUNT")
        logon_type = payload.get("LogonType", "")
        package = AUTH_PACKAGES.get(payload.get("AuthenticationPackageName", "").casefold(), "OTHER_OR_NOT_RECORDED")
        rows.append([timestamp, number, host, event_id, source, account,
                     logon_type if logon_type in LOGON_TYPES else "OTHER_OR_NOT_RECORDED",
                     package, safe_code(payload.get("Status")), safe_code(payload.get("SubStatus")),
                     int(key in first), int(key in second)])
    write_csv(args.output / "authentication-events.csv",
              ["event_time_utc", "record_id", "host_alias", "event_id", "source_alias",
               "account_alias", "logon_type", "authentication_package", "status", "substatus",
               "present_in_package_01", "present_in_package_02"], rows)

    # Only print counts. Never print the pseudonym dictionaries or private values.
    print(f"Package 01: {len(first)} records")
    print(f"Package 02: {len(second)} records")
    print(f"Overlap: {len(overlap)} records; new in package 02: {len(second.keys() - first.keys())}; "
          f"only in package 01: {len(first.keys() - second.keys())}")
    print(f"Exported {len(rows)} unique authentication events.")


if __name__ == "__main__":
    main()
