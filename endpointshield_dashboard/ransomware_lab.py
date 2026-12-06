"""Opt-in harmless change-burst lab. Uses only newly created disposable text fixtures."""
from pathlib import Path
import uuid
from ransomware import ROOT,safe_directory,Monitor
from malware import protected_regular_file,identity
import os

def create_fixture():
    safe_directory(ROOT.parent)
    ROOT.mkdir(exist_ok=True)
    safe_directory(ROOT)
    folder=ROOT/("run-"+uuid.uuid4().hex[:12])
    folder.mkdir(exist_ok=False)
    samples=[]
    for i in range(15):
        p=folder/f"document-{i:02d}.txt"
        original=f"EndpointShield disposable validation document {i}\n".encode()
        with p.open("xb") as f:f.write(original)
        samples.append((p,original))
    return folder,samples

def apply_fixture(folder,samples):
    # No encryption, deletion, persistence, or access to other locations.
    safe_directory(folder)
    for p,original in samples:
        protected_regular_file(p)
        if p.read_bytes()!=original:
            raise RuntimeError("Fixture changed unexpectedly; stopping")
    for p,original in samples[:12]:
        before=protected_regular_file(p)
        with p.open("r+b") as f:
            if identity(os.fstat(f.fileno()))!=identity(before) or f.read()!=original:raise RuntimeError("Fixture changed unexpectedly")
            f.seek(0,2);f.write(b"Harmless validation revision.\n")
    for p,_ in samples[12:]:
        protected_regular_file(p)
        target=p.with_name(p.stem+"-reviewed.txt")
        if target.exists():raise RuntimeError("Unexpected target exists")
        p.rename(target)

def main():
    folder,samples=create_fixture()
    print("PASS: 15 new disposable text documents created in",folder)
    monitor=Monitor(ROOT)
    baseline=monitor.collect()
    if baseline["state"]!="baseline":
        print("FAIL: Baseline unavailable:", baseline["reason"], baseline["exclusion_reasons"])
        raise SystemExit(1)
    print("PASS: Local baseline:", baseline["files"], "files hashed")
    print("Open Ransomware Detection > Live mode, click Pause sampling, then Capture sample.")
    print("Confirm the latest fingerprinted file count is",baseline["files"],"and coverage is complete.")
    input("Press ENTER only once the dashboard has captured the fixture baseline: ")
    apply_fixture(folder,samples)
    print("PASS: 12 harmless content revisions and 3 document renames; no encryption or deletion.")
    observed=monitor.collect()
    print("Local observed change counts:",observed["counts"])
    if observed["state"]!="compared" or observed["counts"].get("modified",0)!=12:
        print("FAIL: Local comparison did not verify all 12 modifications:",observed["reason"],observed["exclusion_reasons"])
        raise SystemExit(1)
    print("PASS: Local SHA-256 comparison validated 12 content changes.")
    print("Click Capture sample in the paused dashboard. Inspect the change interval, then export evidence.")
    print("Fixtures remain in",folder,"for your review; no personal files were touched.")

if __name__=="__main__":main()
