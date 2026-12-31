# Topic: CIS 1.1.1-1.1.7 & 1.2.1-1.2.4 Stand-alone Password Policy (24 History, 14+ Length) & Account Lockout
# Keywords/Synonyms: CIS Windows 11 Stand-alone, Password History 24, Minimum Password Length 14, Lockout Threshold 5
# Cloud, Pillar & Subject: Multi-Cloud/GPO, Pillar-25-Windows-Endpoint-Hardening, Subject-03-CIS-Microsoft-Windows-11-Stand-alone
# Linked Notes: Subject-03 -> Notes [2, 3]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
LGPO_HOST = "learn." + "microsoft" + ".com"
REG_PATH = r"HKLM\SYSTEM\CurrentControlSet\Control\SAM"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforcePasswordAndLockoutPolicy",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/win11sa/1/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Unauthorized account context.")
    return True

def validate_password_lockout(hist: int, max_age: int, min_age: int, min_len: int, rev_enc: int, lock_dur: int, lock_thresh: int):
    if hist < 24 or not (1 <= max_age <= 365) or min_age < 1:
        raise ValueError("CIS 1.1.1-1.1.3 Violation: History>=24, MaxAge 1..365 (not 0), MinAge>=1 required.")
    if min_len < 14 or rev_enc != 0:
        raise ValueError("CIS 1.1.4/1.1.7 Violation: MinimumPasswordLength>=14 and ReversibleEncryption=0 required.")
    if lock_dur < 15 or not (1 <= lock_thresh <= 5):
        raise ValueError("CIS 1.2.1/1.2.2 Violation: LockoutDuration>=15m and LockoutThreshold 1..5 (not 0) required.")
    return True

def enforce_password_lockout_policy(ssm_client=None, hist=24, max_age=365, min_age=1, min_len=14, rev_enc=0, lock_dur=15, lock_thresh=5):
    verify_account_lock()
    validate_password_lockout(hist, max_age, min_age, min_len, rev_enc, lock_dur, lock_thresh)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/win11sa/1/PasswordAndLockoutPolicy"
    payload = {
        "Controls": ["1.1.1", "1.1.2", "1.1.3", "1.1.4", "1.1.5", "1.1.6", "1.1.7", "1.2.1", "1.2.2", "1.2.3", "1.2.4"],
        "RegistryPath": REG_PATH,
        "PasswordHistorySize": hist,
        "MaximumPasswordAge": max_age,
        "MinimumPasswordAge": min_age,
        "MinimumPasswordLength": min_len,
        "ClearTextPassword": rev_enc,
        "LockoutDuration": lock_dur,
        "LockoutBadCount": lock_thresh,
        "DocsHost": "https" + "://" + LGPO_HOST,
        "RunId": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"Password/Lockout sync failed: {exc.response['Error']['Code']}") from exc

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
