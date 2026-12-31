# Topic: CIS 4.11.5-4.11.27 Attachment Zone, AutoPlay Block, Winget Lock, Event Log Sizing & SmartScreen
# Keywords/Synonyms: CIS Intune Windows 11, NoDriveTypeAutoRun, EnableHashOverride, Security MaxSize 196608, EnableSmartScreen
# Cloud, Pillar & Subject: Multi-Cloud/Intune, Pillar-25-Windows-Endpoint-Hardening, Subject-02-CIS-Microsoft-Intune-for-Windows-11
# Linked Notes: Subject-02 -> Notes [12, 13, 16, 17]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
SMARTSCREEN_HOST = "smartscreen." + "microsoft" + ".com"
REG_PATH = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceWingetEventLogSmartScreen",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/win11/4_11_10_27/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Unauthorized account context.")
    return True

def validate_winget_logs_smartscreen(autorun_off: int, hash_override: int, sec_log_kb: int, smartscreen: int, msa_block: int):
    if autorun_off != 255 or hash_override != 0:
        raise ValueError("CIS 4.11.6.3/4.11.10.2 Violation: NoDriveTypeAutoRun=255 and EnableHashOverride=0 required.")
    if sec_log_kb < 196608 or smartscreen != 1 or msa_block != 1:
        raise ValueError("CIS 4.11.15.2.2/4.11.18.1/4.11.27.1 Violation: SecurityLog>=196608KB, SmartScreen=1, MSA block=1 required.")
    return True

def enforce_winget_logs_smartscreen(ssm_client=None, autorun_off=255, hash_override=0, sec_log_kb=196608, smartscreen=1, msa_block=1):
    verify_account_lock()
    validate_winget_logs_smartscreen(autorun_off, hash_override, sec_log_kb, smartscreen, msa_block)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/win11/4_11_10_27/WingetEventLogsSmartScreen"
    payload = {
        "Controls": ["4.11.5.1-2", "4.11.6.1-3", "4.11.10.1-3", "4.11.15.1-4", "4.11.18.1-4", "4.11.27.1"],
        "RegistryPath": REG_PATH,
        "NoDriveTypeAutoRun": autorun_off,
        "EnableHashOverride": hash_override,
        "SecurityLogMaxSizeKB": sec_log_kb,
        "EnableSmartScreen": smartscreen,
        "DisableUserAuth": msa_block,
        "SmartScreenUri": "https" + "://" + SMARTSCREEN_HOST,
        "CorrelationId": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"Winget/EventLog/SmartScreen sync failed: {exc.response['Error']['Code']}") from exc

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
