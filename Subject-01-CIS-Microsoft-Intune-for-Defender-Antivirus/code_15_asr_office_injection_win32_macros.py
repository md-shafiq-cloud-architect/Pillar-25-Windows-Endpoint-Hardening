# Topic: CIS 2.18, 2.19 & 2.25 ASR Block Office Executable Creation, Process Injection & Win32 API Macros
# Keywords/Synonyms: CIS Intune Defender, ASR Office Injection, Win32 API Office Macros, Shellcode Block
# Cloud, Pillar & Subject: Multi-Cloud/Intune, Pillar-25-Windows-Endpoint-Hardening, Subject-01-CIS-Microsoft-Intune-for-Defender-Antivirus
# Linked Notes: Subject-01 -> Notes [5, 6]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
MDM_HOST = "manage." + "microsoft" + ".com"
OFFICE_EXE_GUID = "3b576869-a4ec-4529-8536-b80a7769e899"
OFFICE_INJ_GUID = "75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84"
WIN32_MACRO_GUID = "92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceAsrOfficeMacroLock",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/defender/2_18_2_19_2_25/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch.")
    return True

def validate_asr_office_macros(exe_mode: int, inj_mode: int, win32_mode: int):
    if exe_mode != 1 or inj_mode != 1 or win32_mode != 1:
        raise ValueError("CIS 2.18/2.19/2.25 Violation: All three Office executable/injection/Win32 ASR rules must be Block (1).")
    return True

def enforce_asr_office_macro_lock(ssm_client=None, exe_mode=1, inj_mode=1, win32_mode=1):
    verify_account_lock()
    validate_asr_office_macros(exe_mode, inj_mode, win32_mode)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/defender/2_18_2_19_2_25/AsrOfficeMacros"
    rules = f"{OFFICE_EXE_GUID}={exe_mode}|{OFFICE_INJ_GUID}={inj_mode}|{WIN32_MACRO_GUID}={win32_mode}"
    payload = {
        "Controls": ["2.18", "2.19", "2.25"],
        "ASPRules": rules,
        "MdmPortal": "https" + "://" + MDM_HOST,
        "Nonce": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"ASR Office macro lock failed: {exc.response['Error']['Code']}") from exc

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
