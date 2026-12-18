"""Query OSV for resolved public Maven coordinates. Send no source, project names or credentials."""
import json
from pathlib import Path
import re
import time
import urllib.request

OUT = Path("audit")


def request(path, data=None):
    for delay in (1, 3, 10, None):
        try:
            req = urllib.request.Request("https://api.osv.dev/v1/" + path,
                data=json.dumps(data).encode() if data else None, headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=45) as response:
                return json.load(response)
        except (OSError, ValueError):
            if delay is None:
                raise
            time.sleep(delay)


def inventory(raw):
    graph = raw["graph"]
    if raw["unresolved"]:
        raise ValueError("Unresolved dependencies")
    for project in (":app", ":sparkle"):
        for variant in ("debug", "release", "debugUnitTest", "debugAndroidTest"):
            for kind in ("Compile", "Runtime"):
                scope = project + "/" + variant + kind + "Classpath"
                if not graph.get(scope, {}).get("modules"):
                    raise ValueError("Missing dependencies for " + scope)
    if not graph[":/buildscript"]["modules"]:
        raise ValueError("Missing Gradle plugin graph")
    modules = {}
    for scope, row in graph.items():
        for gav in row["modules"]:
            modules.setdefault(gav, []).append(scope)
    return modules


def scan(modules, api=request):
    hits = {}
    names = sorted(modules)
    for start in range(0, len(names), 100):
        batch = names[start:start + 100]
        queries = []
        for gav in batch:
            ga, version = gav.rsplit(":", 1)
            queries.append({"package": {"ecosystem": "Maven", "name": ga}, "version": version})
        results = api("querybatch", {"queries": queries})["results"]
        if len(results) != len(batch):
            raise ValueError("Incomplete OSV response")
        for gav, result in zip(batch, results):
            if result.get("next_page_token"):
                raise ValueError("Incomplete OSV results for " + gav)
            for hit in result.get("vulns", []):
                key = hit["id"]
                if not re.fullmatch(r"[a-zA-Z0-9._-]+", key):
                    raise ValueError("Unexpected advisory ID")
                if key not in hits:
                    record = api("vulns/" + key)
                    if record["id"] != key:
                        raise ValueError("Advisory mismatch")
                    hits[key] = {"aliases": record.get("aliases", []), "affected": [],
                                 "severity": record.get("severity", []), "packages": record["affected"]}
                hits[key]["affected"].append(gav)
    return hits


def main():
    modules = inventory(json.loads((OUT/"graph.json").read_text()))
    (OUT/"modules.json").write_text(json.dumps(modules, indent=2))
    hits = scan(modules)
    (OUT/"advisories.json").write_text(json.dumps(hits, indent=2))
    report = [f"OSV: {len(modules)} Maven versions, {len(hits)} advisories"]
    for key, record in hits.items():
        report.append(f"- https://osv.dev/vulnerability/{key} " + ", ".join(record["aliases"] + record["affected"]))
    print("\n".join(report))
    (OUT/"dependencies.md").write_text("\n".join(report) + "\n")
    return bool(hits)


if __name__ == "__main__":
    raise SystemExit(main())
