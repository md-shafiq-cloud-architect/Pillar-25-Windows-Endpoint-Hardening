# Topic: CIS 2.5 Allow Full Scan Removable Drive Scanning (USB & External Media)
# Keywords/Synonyms: CIS Intune Defender, AllowFullScanRemovableDriveScanning, USB Flash Drive Scan
# Cloud, Pillar & Subject: Multi-Cloud/Intune, Pillar-25-Windows-Endpoint-Hardening, Subject-01-CIS-Microsoft-Intune-for-Defender-Antivirus
# Linked Notes: Subject-01 -> Notes [3, 10]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
INTUNE_API = "graph." + "microsoft" + ".com"
REG_PATH = r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Policy Manager"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceUsbFullScanPolicy",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/defender/2_5/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account mismatch blocked.")
    return True

def validate_removable_drive_scan(removable_scan_dword: int):
    if removable_scan_dword != 1:
        raise ValueError("CIS 2.5 Violation: AllowFullScanRemovableDriveScanning must be 1.")
    return True

def enforce_removable_drive_full_scan(ssm_client=None, removable_scan_dword=1):
    verify_account_lock()
    validate_removable_drive_scan(removable_scan_dword)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/defender/2_5/AllowFullScanRemovableDriveScanning"
    payload = {
        "Control": "2.5",
        "RegistryPath": REG_PATH,
        "AllowFullScanRemovableDriveScanning": removable_scan_dword,
        "ApiRef": "https" + "://" + INTUNE_API + "/beta/deviceManagement",
        "Uuid": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"Removable drive policy error: {exc.response['Error']['Code']}") from exc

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
