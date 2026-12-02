"""Offline audit of normalized AWS-style configuration snapshots."""
import argparse
import html
import ipaddress
import json
from pathlib import Path

SCHEMA = {
    "buckets": ("id", "block_public_acls", "ignore_public_acls", "block_public_policy", "restrict_public_buckets", "encrypted"),
    "iam_users": ("id", "mfa"),
    "security_groups": ("id", "ingress"),
    "trails": ("id", "logging"),
    "volumes": ("id", "encrypted"),
}
def validate(snapshot):
    if not isinstance(snapshot, dict):
        raise ValueError("Snapshot must be an object")
    for collection, keys in SCHEMA.items():
        rows = snapshot.get(collection)
        if not isinstance(rows, list):
            raise ValueError(f"Missing or invalid collection: {collection}")
        seen = set()
        for row in rows:
            if not isinstance(row, dict) or any(k not in row for k in keys):
                raise ValueError(f"Missing fields in {collection}")
            rid = row["id"]
            if not isinstance(rid, str) or not rid.strip() or rid in seen:
                raise ValueError(f"Invalid or duplicate ID in {collection}")
            seen.add(rid)
            for key in keys[1:]:
                if key == "ingress":
                    if not isinstance(row[key], list):
                        raise ValueError("Ingress must be a list")
                    for rule in row[key]:
                        if not isinstance(rule, dict) or not {"protocol","from_port","to_port","cidr"} <= rule.keys():
                            raise ValueError("Invalid ingress rule")
                        if rule["protocol"] not in ("tcp","udp","all"):
                            raise ValueError("Unsupported protocol")
                        lo, hi = rule["from_port"], rule["to_port"]
                        if type(lo) is not int or type(hi) is not int or not 0 <= lo <= hi <= 65535:
                            raise ValueError("Invalid port range")
                        ipaddress.ip_network(rule["cidr"], strict=True)
                elif type(row[key]) is not bool:
                    raise ValueError(f"{collection}.{key} must be boolean")

def audit(snapshot):
    validate(snapshot)
    findings = []
    def add(code, severity, resource, message, remediation):
        findings.append(dict(control=code,severity=severity,resource=resource,message=message,remediation=remediation))
    for b in snapshot["buckets"]:
        if not all(b[k] for k in SCHEMA["buckets"][1:-1]):
            add("S3-01","HIGH",b["id"],"Public access block incomplete","Enable all four S3 public access block settings; review exceptions.")
        if not b["encrypted"]:
            add("S3-02","MEDIUM",b["id"],"Default encryption not confirmed","Review and configure default encryption.")
    for u in snapshot["iam_users"]:
        if not u["mfa"]:
            add("IAM-01","HIGH",u["id"],"MFA not enabled","Enable MFA or replace long-lived users with federated access.")
    for g in snapshot["security_groups"]:
        for r in g["ingress"]:
            if ipaddress.ip_network(r["cidr"]).prefixlen == 0 and (r["protocol"] == "all" or (r["protocol"] == "tcp" and any(r["from_port"] <= p <= r["to_port"] for p in (22,3389)))):
                add("NET-01","HIGH",g["id"],"Unrestricted administrative ingress","Restrict SSH/RDP ingress to approved management networks.")
                break
    for t in snapshot["trails"]:
        if not t["logging"]:
            add("LOG-01","HIGH",t["id"],"Trail logging disabled","Enable and verify CloudTrail logging.")
    for v in snapshot["volumes"]:
        if not v["encrypted"]:
            add("EBS-01","MEDIUM",v["id"],"Volume encryption disabled","Plan migration to an encrypted volume.")
    return sorted(findings,key=lambda f:(f["severity"] != "HIGH",f["control"],f["resource"]))

def render(findings):
    fields = ("severity","control","resource","message","remediation")
    rows = "".join("<tr>"+"".join("<td>"+html.escape(f[k])+"</td>" for k in fields)+"</tr>" for f in findings)
    high = sum(f["severity"]=="HIGH" for f in findings)
    return f"""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Cloud audit report</title><style>body{{font:16px system-ui;background:#f3f6fa;color:#183249;margin:32px}}main{{max-width:1200px;margin:auto}}table{{border-collapse:collapse;background:white;width:100%}}td,th{{padding:12px;text-align:left;border-bottom:1px solid #dbe3ec}}th{{background:#183249;color:white}}.scroll{{overflow:auto}}.summary{{background:white;padding:20px;border-radius:8px;margin:24px 0}}input{{padding:10px;font:inherit}}</style><main><h1>Cloud configuration audit</h1><p>Offline snapshot review · findings require human verification</p><div class="summary"><strong>{len(findings)} findings · {high} high · {len(findings)-high} medium</strong></div><label>Search findings <input id="q"></label><div class="scroll"><table><thead><tr>{''.join('<th>'+k.title()+'</th>' for k in fields)}</tr></thead><tbody>{rows}</tbody></table></div></main><script>document.getElementById('q').addEventListener('input',e=>{{for(const r of document.querySelectorAll('tbody tr'))r.hidden=!r.textContent.toLowerCase().includes(e.target.value.toLowerCase());}});</script></html>"""

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("snapshot",type=Path)
    p.add_argument("--out",type=Path,default=Path("output"))
    p.add_argument("--fail-on-high",action="store_true")
    args=p.parse_args()
    try:
        findings=audit(json.loads(args.snapshot.read_text(encoding="utf-8")))
    except (ValueError,TypeError,OSError) as e:
        p.error(str(e))
    args.out.mkdir(parents=True,exist_ok=True)
    (args.out/"findings.json").write_text(json.dumps(findings,indent=2)+"\n",encoding="utf-8")
    (args.out/"report.html").write_text(render(findings),encoding="utf-8")
    print(f"{len(findings)} findings; reports in {args.out}")
    return 2 if args.fail_on_high and any(f["severity"]=="HIGH" for f in findings) else 0

if __name__=="__main__":
    raise SystemExit(main())
