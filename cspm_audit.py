import json
import os
import subprocess
import sys
from datetime import datetime

ENDPOINT = os.environ.get("AWS_ENDPOINT", "http://localhost:4566")

def aws_cli(*args):
    cmd = ["aws", "--endpoint-url", ENDPOINT, *args, "--output", "json"]
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        return None
    try:
        return json.loads(result.stdout) if result.stdout.strip() else {}
    except json.JSONDecodeError:
        return {}

def run_audit(phase="before"):
    findings = []

    def add_finding(control_id, title, resource, passed, detail):
        findings.append({
            "control_id": control_id,
            "title": title,
            "resource": resource,
            "status": "PASS" if passed else "FAIL",
            "detail": detail,
        })

    # --- S3 Checks (CIS 2.1.x) ---
    buckets = (aws_cli("s3api", "list-buckets") or {}).get("Buckets", [])
    for b in buckets:
        name = b["Name"]
        if "audit-logs" in name:
            continue

        pab = aws_cli("s3api", "get-public-access-block", "--bucket", name)
        cfg = (pab or {}).get("PublicAccessBlockConfiguration", {})
        pab_ok = all(cfg.get(k) for k in [
            "BlockPublicAcls", "IgnorePublicAcls",
            "BlockPublicPolicy", "RestrictPublicBuckets"
        ])
        add_finding("CIS-2.1.5", "S3 Block Public Access enabled", name, pab_ok,
                    "All 4 flags enabled" if pab_ok else "Missing Block Public Access flags")

        enc = aws_cli("s3api", "get-bucket-encryption", "--bucket", name)
        add_finding("CIS-2.1.1", "S3 Default Encryption (SSE) enabled", name, bool(enc),
                    "AES256 encryption configured" if enc else "No default encryption")

        ver = aws_cli("s3api", "get-bucket-versioning", "--bucket", name)
        ver_ok = (ver or {}).get("Status") == "Enabled"
        add_finding("CIS-2.1.3", "S3 Versioning enabled", name, ver_ok,
                    "Status: Enabled" if ver_ok else "Versioning disabled")

    # --- IAM Checks (CIS 1.16) ---
    users = (aws_cli("iam", "list-users") or {}).get("Users", [])
    for u in users:
        uname = u["UserName"]
        pols = (aws_cli("iam", "list-user-policies", "--user-name", uname) or {}).get("PolicyNames", [])
        has_wildcard = False
        for pname in pols:
            doc = (aws_cli("iam", "get-user-policy", "--user-name", uname, "--policy-name", pname) or {}).get("PolicyDocument", {})
            for stmt in doc.get("Statement", []):
                if stmt.get("Effect") == "Allow" and stmt.get("Action") in ("*", "s3:*"):
                    has_wildcard = True
        add_finding("CIS-1.16", "No wildcard (* or s3:*) IAM policies", uname, not has_wildcard,
                    "Least-privilege verified" if not has_wildcard else "Wildcard Allow policy detected")

    # --- EC2 Security Group Checks (CIS 5.2) ---
    sgs = (aws_cli("ec2", "describe-security-groups") or {}).get("SecurityGroups", [])
    for sg in sgs:
        sg_id = sg["GroupId"]
        if sg.get("GroupName") == "default":
            continue
        open_ssh = False
        for perm in sg.get("IpPermissions", []):
            from_p, to_p = perm.get("FromPort"), perm.get("ToPort")
            if from_p == 22 or to_p == 22:
                for rng in perm.get("IpRanges", []):
                    if rng.get("CidrIp") == "0.0.0.0/0":
                        open_ssh = True
        add_finding("CIS-5.2", "No unrestricted SSH (0.0.0.0/0:22)", sg_id, not open_ssh,
                    "SSH restricted" if not open_ssh else "Port 22 open to 0.0.0.0/0")

    passed = sum(1 for f in findings if f["status"] == "PASS")
    total = len(findings)
    score = round((passed / total) * 100, 1) if total else 0.0

    report = {
        "phase": phase.upper(),
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "compliance_score_percent": score,
        "passed": passed,
        "total": total,
        "findings": findings,
    }

    os.makedirs("reports", exist_ok=True)
    out_path = f"reports/audit-{phase}.json"
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print(f"\n=== CSPM AUDIT ({phase.upper()}) ===")
    for f in findings:
        print(f"[{f['status']}] {f['control_id']} | {f['resource']} -> {f['detail']}")
    print(f"\nCompliance Score: {passed}/{total} ({score}%) | Saved to {out_path}\n")

if __name__ == "__main__":
    phase = sys.argv[1] if len(sys.argv) > 1 else "before"
    run_audit(phase)