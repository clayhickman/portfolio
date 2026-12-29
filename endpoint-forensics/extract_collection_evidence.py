#!/usr/bin/env python3
"""Export allowlisted acquisition and Defender test evidence from private packages.

Run after extracting the two original archives and, in each, extracting
MPOperationalEvents.txt from the collected Defender support CAB into cab-selected/.
No private names, addresses, command lines, or full file paths are exported.
"""
import argparse
import csv
from datetime import datetime
from pathlib import Path
import re


def write_csv(path, header, rows):
    with path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file, lineterminator="\n")
        writer.writerow(header)
        writer.writerows(rows)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("package01", type=Path)
    p.add_argument("package02", type=Path)
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    acquisitions, processes, events = [], [], {}
    for n, root in enumerate((args.package01, args.package02), 1):
        label = f"Package {n:02}"
        with (root / "Forensics Collection Summary.csv").open(encoding="utf-8-sig", newline="") as file:
            commands = list(csv.DictReader(file))
        with (root / "Processes/Processes.csv").open(encoding="utf-8-sig", newline="") as file:
            next(file)
            proc = list(csv.DictReader(file))
        prefetch = list((root / "Prefetch Files").rglob("*.pf"))
        acquisitions.append([label, len(commands),
                             sum(x["Status"].strip() == "Completed" for x in commands),
                             sum(x["hError"].strip() == "0" for x in commands),
                             (root / "Security Event Log/Security.evtx").stat().st_size,
                             len(proc), len(prefetch)])
        matched = [x for x in proc if x.get("Name", "").lower() == "powershell.exe"
                   and "test-wdatp-test" in x.get("CommandLine", "").lower()
                   and "invoice.exe" in x.get("CommandLine", "").lower()
                   and "127.0.0.1" in x.get("CommandLine", "")]
        processes.append([label, len(matched), sum(x.name.upper().startswith("INVOICE.EXE-") for x in prefetch)])
        raw = (root / "cab-selected/MPOperationalEvents.txt").read_text(encoding="utf-16")
        for block in re.split(r"^\*{10,}\s*$", raw, flags=re.M):
            if "Virus:DOS/EICAR_Test_File" not in block:
                continue
            header = block.strip().splitlines()[0].split("\t")
            event_id = int(header[5])
            if event_id not in (1116, 1117):
                continue
            timestamp = datetime.strptime(header[0], "%m/%d/%Y %I:%M:%S %p").isoformat()
            def field(name):
                m = re.search(r"^\s*" + re.escape(name) + r":\s*(.*?)\s*$", block, re.M)
                return m.group(1) if m else ""
            path = field("Path").lower()
            category = ("USER_PROFILE/big-malware.exe" if "big-malware.exe" in path else
                        "PROGRAMDATA/EICAR.txt" if "programdata" in path and "eicar.txt" in path else
                        "REDACTED_TEST_FILE")
            action = "Quarantine" if field("Action").lower() == "quarantine" else ""
            status = "No additional actions required" if field("Action Status").lower() == "no additional actions required" else ""
            error = "0x00000000" if field("Error Code").lower() == "0x00000000" else ""
            # In this dataset, time, event ID and selected details distinguish each record.
            key = (timestamp, event_id, "Virus:DOS/EICAR_Test_File", category, action, status, error)
            events.setdefault(key, set()).add(n)
    write_csv(args.output / "acquisition-summary.csv",
              ["package", "collection_commands", "completed_commands", "zero_error_commands",
               "security_evtx_bytes", "process_rows", "prefetch_files"], acquisitions)
    write_csv(args.output / "edr-test-process.csv",
              ["package", "matching_powershell_process_rows", "invoice_exe_prefetch_files"], processes)
    write_csv(args.output / "defender-test-events.csv",
              ["timestamp_as_printed", "event_id", "detection_name", "path_category",
               "action", "action_status", "error_code", "present_in_package_01", "present_in_package_02"],
              [list(key) + [int(1 in packages), int(2 in packages)] for key, packages in sorted(events.items())])


if __name__ == "__main__":
    main()
