"""Offline ZIP verification; no extraction, network, or host changes."""
import argparse
from reports import verify_bundle
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("bundle");p.add_argument("--expected-sha256",help="Independently recorded report body SHA-256");a=p.parse_args()
    if verify_bundle(a.bundle,a.expected_sha256):
        print("PASS: manifest file digests and report record hashes match.")
        print("Unsigned hashes verify consistency, not origin/authenticity.")
        return 0
    print("FAIL: bundle changed, invalid or mismatched.");return 1
if __name__=="__main__":raise SystemExit(main())
