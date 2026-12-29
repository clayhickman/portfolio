#!/usr/bin/env python3
"""Check the published sanitized CSVs for consistency with the report."""
from collections import Counter
import csv
from pathlib import Path

EVIDENCE = Path(__file__).resolve().parent / "evidence"


def read(name):
    with (EVIDENCE / name).open(newline="", encoding="utf-8") as file:
        return list(csv.DictReader(file))


events = read("security-event-counts.csv")
totals = {k: sum(int(r[k]) for r in events) for k in
          ("package_01", "package_02", "overlap", "new_in_package_02")}
assert totals == {"package_01": 3147, "package_02": 19100,
                  "overlap": 3147, "new_in_package_02": 15953}
assert all(int(r["package_01"]) == int(r["overlap"]) and
           int(r["package_02"]) - int(r["overlap"]) == int(r["new_in_package_02"])
           for r in events)

auth = read("authentication-events.csv")
assert len({(r["host_alias"], r["record_id"], r["event_id"], r["event_time_utc"]) for r in auth}) == len(auth)
assert Counter(r["event_id"] for r in auth) == {"4624": 246, "4625": 147}
for package in ("01", "02"):
    expected = {r["event_id"]: int(r[f"package_{package}"]) for r in events if r["event_id"] in ("4624", "4625")}
    actual = Counter(r["event_id"] for r in auth if r[f"present_in_package_{package}"] == "1")
    assert actual == expected
failed = [r for r in auth if r["event_id"] == "4625"]
success = [r for r in auth if r["event_id"] == "4624"]
assert Counter((r["source_alias"], r["account_alias"]) for r in failed) == {
    ("SRC-02", "Test"): 2, ("SRC-03", "Administrator"): 145}
assert all((r["logon_type"], r["authentication_package"], r["status"], r["substatus"]) ==
           ("3", "NTLM", "0xc000006d", "0xc0000064") for r in failed)
assert not ({r["source_alias"] for r in failed} & {r["source_alias"] for r in success})
assert Counter(r["source_alias"] for r in success) == {"SRC-01": 12, "NOT_RECORDED": 234}
defender = read("defender-test-events.csv")
assert Counter(r["event_id"] for r in defender) == {"1116": 5, "1117": 4}
assert all(r["detection_name"] == "Virus:DOS/EICAR_Test_File" for r in defender)
assert all((r["action"], r["action_status"], r["error_code"]) ==
           ("Quarantine", "No additional actions required", "0x00000000")
           for r in defender if r["event_id"] == "1117")
assert Counter(r["event_id"] for r in defender if r["present_in_package_01"] == "1") == {"1116": 2, "1117": 1}
acq = read("acquisition-summary.csv")
assert all(r["collection_commands"] == r["completed_commands"] == r["zero_error_commands"] == "70" for r in acq)
proc = read("edr-test-process.csv")
assert [(r["matching_powershell_process_rows"], r["invoice_exe_prefetch_files"]) for r in proc] == [("1", "0"), ("0", "0")]
print("Verified: 19,100 Security records; 3,147 overlapping; 15,953 new.")
print("Verified: 147 failed logons; no recorded successful logon from either failed source.")
print("Verified: 5 EICAR detections; 4 successful quarantine records.")
print("Verified: 1 apparent MDE test process in Package 01; none in Package 02.")
