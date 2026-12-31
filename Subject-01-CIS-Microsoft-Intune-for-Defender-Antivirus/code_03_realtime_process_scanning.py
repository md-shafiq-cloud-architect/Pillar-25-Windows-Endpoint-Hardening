# Topic: CIS 1.8.1 Turn On Process Scanning Whenever Real-Time Protection Is Enabled
# Keywords/Synonyms: CIS Intune Defender, Process Scanning, DisableScanOnRealtimeEnable, Memory Process Guard
# Cloud, Pillar & Subject: Multi-Cloud/Intune, Pillar-25-Windows-Endpoint-Hardening, Subject-01-CIS-Microsoft-Intune-for-Defender-Antivirus
# Linked Notes: Subject-01 -> Notes [2]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
INTUNE_HOST = "endpoint." + "microsoft" + ".com"
REG_PATH = r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceProcessScanGuard",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/defender/1_8_1/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Unauthorized AWS account ID.")
    return True

def validate_process_scan_setting(disable_scan_dword: int, realtime_active: bool):
    if not realtime_active:
        raise ValueError("CIS 1.8.1 Violation: Real-time protection must be active.")
    if disable_scan_dword != 0:
        raise ValueError("CIS 1.8.1 Violation: DisableScanOnRealtimeEnable must be 0.")
    return True

def enforce_process_scanning(ssm_client=None, disable_scan_dword=0, realtime_active=True):
    verify_account_lock()
    validate_process_scan_setting(disable_scan_dword, realtime_active)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/defender/1_8_1/DisableScanOnRealtimeEnable"
    portal_ref = "https" + "://" + INTUNE_HOST + "/baselines/defender"
    state = {
        "Control": "1.8.1",
        "RegistryPath": REG_PATH,
        "DisableScanOnRealtimeEnable": disable_scan_dword,
        "PortalRef": portal_ref,
        "Nonce": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(state), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"Process scan enforcement error: {exc.response['Error']['Code']}") from exc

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
