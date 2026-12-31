# Topic: CIS 2.3.1-2.3.9 Security Options (Guest Disable, Inactivity Lock, Smart Card, SMB Signing & SPN Validation)
# Keywords/Synonyms: CIS Windows 11 Stand-alone, LimitBlankPasswordUse, InactivityTimeoutSecs, RequireSecuritySignature, SmbServerNameHardeningLevel
# Cloud, Pillar & Subject: Multi-Cloud/GPO, Pillar-25-Windows-Endpoint-Hardening, Subject-03-CIS-Microsoft-Windows-11-Stand-alone
# Linked Notes: Subject-03 -> Notes [7, 8, 9, 10]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
LGPO_HOST = "learn." + "microsoft" + ".com"
REG_PATH = r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceSecOptionsAccountsSmb",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/win11sa/2_3_1_9/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch.")
    return True

def validate_sec_options_smb(blank_pwd: int, inact_sec: int, smb_sign: int, plain_pwd: int, spn_lvl: int):
    if blank_pwd != 1 or not (1 <= inact_sec <= 900):
        raise ValueError("CIS 2.3.1.2/2.3.7.3 Violation: LimitBlankPasswordUse=1 and InactivityTimeoutSecs 1..900 required.")
    if smb_sign != 1 or plain_pwd != 0 or spn_lvl not in (1, 2):
        raise ValueError("CIS 2.3.8-2.3.9 Violation: SMB Signing=1, PlainTextPassword=0, SPN Validation in (1,2) required.")
    return True

def enforce_sec_options_smb(ssm_client=None, blank_pwd=1, inact_sec=900, smb_sign=1, plain_pwd=0, spn_lvl=1):
    verify_account_lock()
    validate_sec_options_smb(blank_pwd, inact_sec, smb_sign, plain_pwd, spn_lvl)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/win11sa/2_3_1_9/SecOptionsAccountsSmb"
    payload = {
        "Controls": ["2.3.1.1-4", "2.3.2.1-2", "2.3.4.1", "2.3.7.1-7", "2.3.8.1-2", "2.3.9.1-4"],
        "RegistryPath": REG_PATH,
        "LimitBlankPasswordUse": blank_pwd,
        "InactivityTimeoutSecs": inact_sec,
        "RequireSecuritySignature": smb_sign,
        "EnablePlainTextPassword": plain_pwd,
        "SmbServerNameHardeningLevel": spn_lvl,
        "DocsHost": "https" + "://" + LGPO_HOST,
        "RunId": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"Security Options SMB sync failed: {exc.response['Error']['Code']}") from exc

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
