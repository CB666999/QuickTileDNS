"""Publish only test identifiers and first failure line from synthetic CI results."""
from pathlib import Path
import xml.etree.ElementTree as ET

root = Path("app/build/outputs/androidTest-results/connected")
cases = failed = skipped = 0
for path in sorted(root.rglob("*.xml")):
    try:
        tree = ET.parse(path)
    except ET.ParseError:
        continue
    for case in tree.iter("testcase"):
        cases += 1
        name = f"{case.get('classname', '?')}.{case.get('name', '?')}"
        if case.find("skipped") is not None:
            skipped += 1
        failure = case.find("failure")
        if failure is None:
            failure = case.find("error")
        if failure is not None:
            failed += 1
            first = (failure.text or failure.get("message", "")).strip().splitlines()
            print(f"FAILED {name}: {first[0][:300] if first else 'No details'}")
        elif "DnsEditorInstrumentedTest" in name:
            print(f"{'SKIPPED' if case.find('skipped') is not None else 'PASSED'} {name}")
print(f"Android tests: {cases}, failed: {failed}, skipped: {skipped}")
