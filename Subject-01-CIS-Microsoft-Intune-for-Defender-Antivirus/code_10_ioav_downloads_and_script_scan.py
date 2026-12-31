# Topic: CIS 2.8 & 2.9 Scan All Downloaded Files/Attachments (IOAV) and Block Malicious Scripts
# Keywords/Synonyms: CIS Intune Defender, AllowIOAVProtection, AllowScriptScanning, AMSI Script Guard
# Cloud, Pillar & Subject: Multi-Cloud/Intune, Pillar-25-Windows-Endpoint-Hardening, Subject-01-CIS-Microsoft-Intune-for-Defender-Antivirus
# Linked Notes: Subject-01 -> Notes [4]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
AMSI_CLOUD_HOST = "smartscreen." + "microsoft" + ".com"
REG_PATH = r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Policy Manager"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceIoavAndScriptGuard",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/defender/2_8_2_9/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Unauthorized account context.")
    return True

def validate_ioav_and_script(ioav_dword: int, script_scan_dword: int):
    if ioav_dword != 1 or script_scan_dword != 1:
        raise ValueError("CIS 2.8/2.9 Violation: AllowIOAVProtection and AllowScriptScanning must be 1.")
    return True

def enforce_ioav_and_script_scan(ssm_client=None, ioav_dword=1, script_scan_dword=1):
    verify_account_lock()
    validate_ioav_and_script(ioav_dword, script_scan_dword)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/defender/2_8_2_9/IoavAndScriptScan"
    doc = {
        "Controls": ["2.8", "2.9"],
        "RegistryPath": REG_PATH,
        "AllowIOAVProtection": ioav_dword,
        "AllowScriptScanning": script_scan_dword,
        "SmartScreenRef": "https" + "://" + AMSI_CLOUD_HOST,
        "EventUuid": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(doc), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"IOAV/Script scan policy error: {exc.response['Error']['Code']}") from exc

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
