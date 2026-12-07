"""Offline checksum verification for exported audit chain."""
import argparse,json,sys
from pathlib import Path
from audit_center import verify
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("file",type=Path);p.add_argument("--expected-head");a=p.parse_args()
    try:
        if a.file.stat().st_size>8_000_000:raise ValueError("Export exceeds bound")
        d=json.loads(a.file.read_text(encoding="utf-8"))
        valid=verify(d,a.expected_head)
    except (OSError,ValueError,TypeError):valid=False
    print("PASS: retained chain consistent" if valid else "FAIL: unreadable or inconsistent chain")
    if valid:print("Head:",d["head"]["sha256"],"| records:",len(d["events"]),"| independently trusted head supplied:",bool(a.expected_head))
    return 0 if valid else 1
if __name__=="__main__":sys.exit(main())
