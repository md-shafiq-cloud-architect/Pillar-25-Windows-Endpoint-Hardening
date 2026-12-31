# Topic: CIS 5.1-5.44 Stand-alone System Services Hardening (Disable 44 Unnecessary Services Start=4)
# Keywords/Synonyms: CIS Windows 11 Stand-alone, System Services Start 4, Spooler, RemoteRegistry, WinRM, PNRPsvc, Xbox
# Cloud, Pillar & Subject: Multi-Cloud/GPO, Pillar-25-Windows-Endpoint-Hardening, Subject-03-CIS-Microsoft-Windows-11-Stand-alone
# Linked Notes: Subject-03 -> Notes [14, 15, 16, 17]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
SECURITY_HOST = "security." + "microsoft" + ".com"
REG_PATH = r"HKLM\SYSTEM\CurrentControlSet\Services"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceSection5SystemServices",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/win11sa/5/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Unauthorized account context.")
    return True

def validate_system_services(start_dword: int, service_count: int):
    if start_dword != 4 or service_count < 44:
        raise ValueError("CIS 5.1-5.44 Violation: All 44 target system services must be set to Start=4 (Disabled).")
    return True

def enforce_system_services_lock(ssm_client=None, start_dword=4, service_count=44):
    verify_account_lock()
    validate_system_services(start_dword, service_count)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/win11sa/5/SystemServicesLock"
    payload = {
        "Controls": [f"5.{i}" for i in range(1, 45)],
        "RegistryBase": REG_PATH,
        "StartDword": start_dword,
        "HardenedServiceCount": service_count,
        "KeyDisabledServices": ["BTAGService", "bthserv", "Browser", "PNRPsvc", "Spooler", "TermService", "RemoteRegistry", "LanmanServer", "icssvc", "WinRM"],
        "Portal": "https" + "://" + SECURITY_HOST,
        "RunId": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"System Services sync failed: {exc.response['Error']['Code']}") from exc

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
