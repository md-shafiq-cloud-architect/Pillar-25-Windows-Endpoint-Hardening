# Topic: CIS 17.1.1-17.9.5 Advanced Audit Policy Configuration (Logon, Account Mgmt, Process Creation & System Integrity)
# Keywords/Synonyms: CIS Windows 11 Stand-alone, auditpol, Credential Validation, Removable Storage, MPSSVC Rule-Level Policy Change
# Cloud, Pillar & Subject: Multi-Cloud/GPO, Pillar-25-Windows-Endpoint-Hardening, Subject-03-CIS-Microsoft-Windows-11-Stand-alone
# Linked Notes: Subject-03 -> Notes [20, 21, 22, 23]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
LGPO_HOST = "learn." + "microsoft" + ".com"
AUDIT_CLI = "auditpol.exe /get /category:*"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceSection17AuditPolicies",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/win11sa/17/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Unauthorized caller account.")
    return True

def validate_section17_audit(cred_val: str, proc_create: str, rem_store: str, sys_integ: str):
    if cred_val != "Success and Failure" or rem_store != "Success and Failure" or sys_integ != "Success and Failure":
        raise ValueError("CIS 17.1.1/17.6.4/17.9.5 Violation: Credential Validation, Removable Storage & System Integrity require 'Success and Failure'.")
    if "Success" not in proc_create:
        raise ValueError("CIS 17.3.2 Violation: Process Creation must include 'Success'.")
    return True

def enforce_section17_audit(ssm_client=None, cred_val="Success and Failure", proc_create="Success", rem_store="Success and Failure", sys_integ="Success and Failure"):
    verify_account_lock()
    validate_section17_audit(cred_val, proc_create, rem_store, sys_integ)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/win11sa/17/AdvancedAuditPolicy"
    payload = {
        "Controls": ["17.1.1", "17.2.1-3", "17.3.1-2", "17.5.1-6", "17.6.1-4", "17.7.1-5", "17.8.1", "17.9.1-5"],
        "AuditCommand": AUDIT_CLI,
        "CredentialValidation": cred_val,
        "ProcessCreation": proc_create,
        "RemovableStorage": rem_store,
        "SystemIntegrity": sys_integ,
        "DocsHost": "https" + "://" + LGPO_HOST,
        "TraceId": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"Section 17 Audit sync failed: {exc.response['Error']['Code']}") from exc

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
