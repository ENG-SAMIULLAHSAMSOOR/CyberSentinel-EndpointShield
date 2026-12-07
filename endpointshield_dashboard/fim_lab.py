"""Harmless integrity validation; only new disposable text documents are modified."""
import argparse
import os
from pathlib import Path
import uuid
from fim import ROOT, BASELINE, capture_baseline, collect
from ransomware import safe_directory
from malware import protected_regular_file, identity

def create_fixture(root=ROOT):
    safe_directory(root.parent)
    root.mkdir(exist_ok=True);safe_directory(root)
    folder=root/("fim-lab-"+uuid.uuid4().hex[:12]);folder.mkdir()
    rows=[]
    for i in range(8):
        p=folder/f"document-{i:02d}.txt"
        original=f"EndpointShield integrity validation fixture {i}\n".encode()
        with p.open("xb") as f:f.write(original)
        rows.append((p,original))
    return folder,rows

def apply_fixture(folder,rows):
    safe_directory(folder)
    for p,original in rows:
        protected_regular_file(p)
        if p.read_bytes()!=original:raise RuntimeError("Fixture changed unexpectedly")
    for p,original in rows[:3]:
        before=protected_regular_file(p)
        with p.open("r+b") as f:
            if identity(os.fstat(f.fileno()))!=identity(before) or f.read()!=original:raise RuntimeError("Fixture changed")
            f.seek(0,2);f.write(b"Harmless document revision.\n")
    old=rows[3][0];new=old.with_name("document-03-reviewed.txt")
    protected_regular_file(old)
    if new.exists():raise RuntimeError("Unexpected rename target")
    old.rename(new)
    p=rows[4][0];st=protected_regular_file(p)
    os.utime(p,ns=(st.st_atime_ns,st.st_mtime_ns+2_000_000_000))
    with (folder/"new-document.txt").open("xb") as f:f.write(b"New harmless validation document.\n")

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--replace-baseline",action="store_true")
    args=parser.parse_args()
    if BASELINE.exists() and not args.replace_baseline:
        print("Existing baseline preserved. To deliberately establish a new baseline, run again with --replace-baseline.")
        raise SystemExit(1)
    folder,rows=create_fixture()
    env=capture_baseline(replace=args.replace_baseline)
    print("PASS: persistent baseline captured",len(env["payload"]["files"]),"files.")
    print("Open File Integrity > Live mode. You should see baseline verified and no drift.")
    input("Press ENTER to apply harmless changes to the new fixtures only: ")
    apply_fixture(folder,rows)
    result=collect()
    print("Observed changes:",result["counts"])
    if result["state"]!="compared" or result["counts"].get("modified",0)!=3:
        print("FAIL: comparison unavailable or unexpected:",result["reason"]);raise SystemExit(1)
    print("PASS: baseline remains unchanged; three content changes verified. Refresh File Integrity to inspect evidence.")
    print("Fixtures remain in",folder,"for inspection.")
if __name__=="__main__":main()
