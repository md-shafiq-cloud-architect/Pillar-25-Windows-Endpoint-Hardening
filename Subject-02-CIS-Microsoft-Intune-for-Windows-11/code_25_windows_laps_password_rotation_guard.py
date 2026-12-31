# Topic: CIS 107.1-107.6 Windows LAPS Hardening (Entra ID Backup, 30-Day Rotation, 15+ Char Complexity & 8h Reset Delay)
# Keywords/Synonyms: CIS Intune Windows 11, Windows LAPS, BackupDirectory Azure AD, PasswordLength 15, PostAuthenticationResetDelay
# Cloud, Pillar & Subject: Multi-Cloud/Intune, Pillar-25-Windows-Endpoint-Hardening, Subject-02-CIS-Microsoft-Intune-for-Windows-11
# Linked Notes: Subject-02 -> Notes [50, 51]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
GRAPH_HOST = "graph." + "microsoft" + ".com"
REG_PATH = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceWindowsLapsRotation",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/win11/107/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Unauthorized account context.")
    return True

def validate_windows_laps(backup_dir: int, age_days: int, complexity: int, pwd_len: int, post_act: int, reset_hrs: int):
    if backup_dir != 1 or not (1 <= age_days <= 30):
        raise ValueError("CIS 107.1/107.2 Violation: BackupDirectory must be 1 (Azure AD) and PasswordAgeDays <= 30.")
    if complexity not in (4, 6, 7, 8) or pwd_len < 15:
        raise ValueError("CIS 107.3/107.4 Violation: PasswordComplexity in (4,6,7,8) and PasswordLength >= 15 required.")
    if post_act not in (3, 5) or not (1 <= reset_hrs <= 8):
        raise ValueError("CIS 107.5/107.6 Violation: PostAuthenticationActions in (3,5) and ResetDelay 1..8h (not 0) required.")
    return True

def enforce_windows_laps_guard(ssm_client=None, backup_dir=1, age_days=30, complexity=4, pwd_len=15, post_act=3, reset_hrs=8):
    verify_account_lock()
    validate_windows_laps(backup_dir, age_days, complexity, pwd_len, post_act, reset_hrs)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/win11/107/WindowsLapsGuard"
    payload = {
        "Controls": ["107.1", "107.2", "107.3", "107.4", "107.5", "107.6"],
        "RegistryPath": REG_PATH,
        "BackupDirectory": backup_dir,
        "PasswordAgeDays": age_days,
        "PasswordComplexity": complexity,
        "PasswordLength": pwd_len,
        "PostAuthenticationActions": post_act,
        "PostAuthenticationResetDelayHours": reset_hrs,
        "GraphUri": "https" + "://" + GRAPH_HOST,
        "TraceId": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"Windows LAPS sync failed: {exc.response['Error']['Code']}") from exc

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
