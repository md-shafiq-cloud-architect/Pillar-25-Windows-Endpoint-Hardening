# Topic: CIS 49.25-49.32 User Account Control (UAC) Secure Desktop, Auto-Deny Standard User & Admin Approval Mode
# Keywords/Synonyms: CIS Intune Windows 11, ConsentPromptBehaviorAdmin, ConsentPromptBehaviorUser, PromptOnSecureDesktop, EnableLUA
# Cloud, Pillar & Subject: Multi-Cloud/Intune, Pillar-25-Windows-Endpoint-Hardening, Subject-02-CIS-Microsoft-Intune-for-Windows-11
# Linked Notes: Subject-02 -> Notes [34]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
MDM_HOST = "manage." + "microsoft" + ".com"
REG_PATH = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceUacSecureDesktop",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/win11/49_25_32/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Unauthorized account ID.")
    return True

def validate_uac_controls(admin_prompt: int, user_prompt: int, filter_admin: int, sec_desk: int, lua_on: int):
    if admin_prompt not in (1, 2) or user_prompt != 0:
        raise ValueError("CIS 49.25/49.26 Violation: Admin prompt must be 1 or 2 and Standard User prompt must be 0 (Auto deny).")
    if filter_admin != 1 or sec_desk != 1 or lua_on != 1:
        raise ValueError("CIS 49.29-49.31 Violation: FilterAdministratorToken=1, PromptOnSecureDesktop=1, EnableLUA=1 required.")
    return True

def enforce_uac_hardening(ssm_client=None, admin_prompt=2, user_prompt=0, filter_admin=1, sec_desk=1, lua_on=1):
    verify_account_lock()
    validate_uac_controls(admin_prompt, user_prompt, filter_admin, sec_desk, lua_on)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/win11/49_25_32/UacSecureDesktop"
    payload = {
        "Controls": ["49.25", "49.26", "49.27", "49.28", "49.29", "49.30", "49.31", "49.32"],
        "RegistryPath": REG_PATH,
        "ConsentPromptBehaviorAdmin": admin_prompt,
        "ConsentPromptBehaviorUser": user_prompt,
        "FilterAdministratorToken": filter_admin,
        "PromptOnSecureDesktop": sec_desk,
        "EnableLUA": lua_on,
        "MdmUri": "https" + "://" + MDM_HOST,
        "EventId": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"UAC hardening sync failed: {exc.response['Error']['Code']}") from exc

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
