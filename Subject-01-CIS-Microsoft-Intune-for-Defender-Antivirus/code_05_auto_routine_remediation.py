# Topic: CIS 1.14 Ensure Routine Threat Remediation Remains Automated
# Keywords/Synonyms: CIS Intune Defender, Turn off routine remediation, DisableRoutinelyTakingAction, Auto Quarantine
# Cloud, Pillar & Subject: Multi-Cloud/Intune, Pillar-25-Windows-Endpoint-Hardening, Subject-01-CIS-Microsoft-Intune-for-Defender-Antivirus
# Linked Notes: Subject-01 -> Notes [2]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
SECURITY_HOST = "security." + "microsoft" + ".com"
REG_PATH = r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceAutoRemediationGuard",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/defender/1_14/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Invalid account context.")
    return True

def validate_routine_remediation(disable_routine_dword: int, user_prompt_delay_sec: int):
    if disable_routine_dword != 0:
        raise ValueError("CIS 1.14 Violation: DisableRoutinelyTakingAction must be 0.")
    if user_prompt_delay_sec > 5:
        raise ValueError("CIS 1.14 Violation: Remediation delay cannot exceed 5 seconds.")
    return True

def enforce_auto_routine_remediation(ssm_client=None, disable_routine_dword=0, user_prompt_delay_sec=5):
    verify_account_lock()
    validate_routine_remediation(disable_routine_dword, user_prompt_delay_sec)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/defender/1_14/DisableRoutinelyTakingAction"
    console_uri = "https" + "://" + SECURITY_HOST + "/incidents"
    payload = {
        "Control": "1.14",
        "RegistryPath": REG_PATH,
        "DisableRoutinelyTakingAction": disable_routine_dword,
        "AutoActionDelaySec": user_prompt_delay_sec,
        "ConsoleRef": console_uri,
        "RunId": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"Routine remediation policy error: {exc.response['Error']['Code']}") from exc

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
