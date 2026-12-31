# Topic: CIS 6.1-6.27 Advanced Security Audit Policy Configuration (Logon, Process Creation, Firewall & Integrity)
# Keywords/Synonyms: CIS Intune Windows 11, auditpol, Credential Validation, Process Creation, MPSSVC Rule Level
# Cloud, Pillar & Subject: Multi-Cloud/Intune, Pillar-25-Windows-Endpoint-Hardening, Subject-02-CIS-Microsoft-Intune-for-Windows-11
# Linked Notes: Subject-02 -> Notes [22, 23, 24, 25]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
SECURITY_HOST = "security." + "microsoft" + ".com"
AUDIT_TOOL = "auditpol.exe /get /category:*"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceSection6AuditPolicy",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/win11/6_1_27/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account ID lock violation.")
    return True

def validate_audit_subcategories(logon_mode: str, proc_mode: str, policy_chg: str, sys_integ: str):
    if logon_mode != "Success and Failure" or sys_integ != "Success and Failure":
        raise ValueError("CIS 6.5/6.27 Violation: Logon and System Integrity must audit 'Success and Failure'.")
    if "Success" not in proc_mode or "Success" not in policy_chg:
        raise ValueError("CIS 6.9/6.17 Violation: Audit Policy Change and Process Creation must include 'Success'.")
    return True

def enforce_section6_audit_policy(ssm_client=None, logon_mode="Success and Failure", proc_mode="Success", policy_chg="Success", sys_integ="Success and Failure"):
    verify_account_lock()
    validate_audit_subcategories(logon_mode, proc_mode, policy_chg, sys_integ)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/win11/6_1_27/AdvancedAuditPolicy"
    payload = {
        "Controls": [f"6.{i}" for i in range(1, 28)],
        "AuditCommand": AUDIT_TOOL,
        "AccountLogon": logon_mode,
        "ProcessCreation": proc_mode,
        "AuditPolicyChange": policy_chg,
        "SystemIntegrity": sys_integ,
        "Console": "https" + "://" + SECURITY_HOST,
        "RunId": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"Section 6 Audit sync failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None):
    client = ssm_client or boto3.client("ssm")
    while CREATED_RESOURCES:
        rtype, rid = CREATED_RESOURCES.pop()
        if rtype == "ssm_param":
            try:
                client.delete_parameter(Name=rid)
            except ClientError:
                pass
    return True
