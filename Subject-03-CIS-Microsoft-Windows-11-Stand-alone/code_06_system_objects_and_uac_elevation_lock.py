# Topic: CIS 2.3.15 & 2.3.17 System Objects ProtectionMode & Full User Account Control (UAC) Hardening
# Keywords/Synonyms: CIS Windows 11 Stand-alone, ObCaseInsensitive, ProtectionMode, FilterAdministratorToken, EnableLUA
# Cloud, Pillar & Subject: Multi-Cloud/GPO, Pillar-25-Windows-Endpoint-Hardening, Subject-03-CIS-Microsoft-Windows-11-Stand-alone
# Linked Notes: Subject-03 -> Notes [13, 14]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
LGPO_HOST = "learn." + "microsoft" + ".com"
REG_PATH = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceSystemObjectsAndUac",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/win11sa/2_3_15_17/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock rejected caller.")
    return True

def validate_sys_objects_uac(case_insens: int, prot_mode: int, admin_prompt: int, user_prompt: int, lua_on: int):
    if case_insens != 1 or prot_mode != 1:
        raise ValueError("CIS 2.3.15.1/2.3.15.2 Violation: ObCaseInsensitive=1 and ProtectionMode=1 required.")
    if admin_prompt not in (1, 2) or user_prompt != 0 or lua_on != 1:
        raise ValueError("CIS 2.3.17 Violation: AdminPrompt in (1,2), UserPrompt=0, EnableLUA=1 required.")
    return True

def enforce_sys_objects_uac(ssm_client=None, case_insens=1, prot_mode=1, admin_prompt=2, user_prompt=0, lua_on=1):
    verify_account_lock()
    validate_sys_objects_uac(case_insens, prot_mode, admin_prompt, user_prompt, lua_on)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/win11sa/2_3_15_17/SystemObjectsAndUac"
    payload = {
        "Controls": ["2.3.15.1", "2.3.15.2"] + [f"2.3.17.{i}" for i in range(1, 9)],
        "RegistryPath": REG_PATH,
        "ObCaseInsensitive": case_insens,
        "ProtectionMode": prot_mode,
        "ConsentPromptBehaviorAdmin": admin_prompt,
        "ConsentPromptBehaviorUser": user_prompt,
        "EnableLUA": lua_on,
        "DocsHost": "https" + "://" + LGPO_HOST,
        "Nonce": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"SystemObjects/UAC sync failed: {exc.response['Error']['Code']}") from exc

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
