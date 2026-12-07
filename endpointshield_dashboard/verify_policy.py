"""Verify an exported local observation policy archive (not a signature)."""
import argparse,json,sys
from pathlib import Path
from settings_policy import verify
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("file",type=Path);p.add_argument("--expected-head");a=p.parse_args()
    try:
        if a.file.stat().st_size>1_000_000:raise ValueError("Archive too large")
        data=json.loads(a.file.read_text(encoding="utf-8"))
        rows=data["history"];ok=data["schema"]==1 and verify(rows) and (not a.expected_head or rows[-1]["sha256"]==a.expected_head)
    except (OSError,ValueError,KeyError,TypeError,OverflowError):ok=False
    print("PASS: policy history consistent" if ok else "FAIL: unreadable or inconsistent policy history")
    if ok:print("Revision:",rows[-1]["revision"],"| digest:",rows[-1]["sha256"])
    return 0 if ok else 1
if __name__=="__main__":sys.exit(main())
