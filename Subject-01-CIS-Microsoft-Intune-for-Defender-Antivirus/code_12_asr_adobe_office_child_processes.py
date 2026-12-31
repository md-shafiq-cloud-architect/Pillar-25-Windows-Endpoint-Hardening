# Topic: CIS 2.11, 2.12 & 2.20 ASR Block Adobe Reader and Office Apps Creating Child Processes
# Keywords/Synonyms: CIS Intune Defender, ASR Child Process, Adobe Reader, Office Macro Child Process
# Cloud, Pillar & Subject: Multi-Cloud/Intune, Pillar-25-Windows-Endpoint-Hardening, Subject-01-CIS-Microsoft-Intune-for-Defender-Antivirus
# Linked Notes: Subject-01 -> Notes [4, 5]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
INTUNE_HOST = "endpoint." + "microsoft" + ".com"
ADOBE_GUID = "7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c"
OFFICE_GUID = "d4f940ab-401b-4efc-aadc-ad5f3c50688a"
COMM_GUID = "26190899-1602-49e8-8b27-eb1d0a1ce869"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceAsrChildProcessGuard",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/defender/2_11_2_12_2_20/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch.")
    return True

def validate_asr_child_processes(adobe_mode: int, office_mode: int, comm_mode: int):
    if adobe_mode != 1:
        raise ValueError("CIS 2.11 Violation: Adobe Reader ASR must be Block (1).")
    if office_mode not in (1, 2) or comm_mode not in (1, 2):
        raise ValueError("CIS 2.12/2.20 Violation: Office & Outlook child process rules must be Block (1) or Audit (2).")
    return True

def enforce_asr_child_process_guard(ssm_client=None, adobe_mode=1, office_mode=2, comm_mode=2):
    verify_account_lock()
    validate_asr_child_processes(adobe_mode, office_mode, comm_mode)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/defender/2_11_2_12_2_20/AsrChildProcesses"
    rules = f"{ADOBE_GUID}={adobe_mode}|{OFFICE_GUID}={office_mode}|{COMM_GUID}={comm_mode}"
    payload = {
        "Controls": ["2.11", "2.12", "2.20"],
        "ASPRules": rules,
        "PortalRef": "https" + "://" + INTUNE_HOST,
        "Token": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"ASR child process error: {exc.response['Error']['Code']}") from exc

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
