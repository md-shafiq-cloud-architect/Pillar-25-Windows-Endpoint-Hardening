# Topic: CIS 2.16 & 2.17 ASR Block Obfuscated Scripts and JS/VBScript Downloaded Executables
# Keywords/Synonyms: CIS Intune Defender, ASR Obfuscated Scripts, JavaScript VBScript Payload Block
# Cloud, Pillar & Subject: Multi-Cloud/Intune, Pillar-25-Windows-Endpoint-Hardening, Subject-01-CIS-Microsoft-Intune-for-Defender-Antivirus
# Linked Notes: Subject-01 -> Notes [5, 10]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
SECURITY_HOST = "security." + "microsoft" + ".com"
OBFUSCATED_GUID = "5beb7efe-fd9a-4556-801d-275e5ffc04cc"
JS_VBS_GUID = "d3e037e1-3eb8-44c8-a917-57927947596d"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceAsrScriptDefense",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/defender/2_16_2_17/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Unauthorized account ID.")
    return True

def validate_asr_scripts(obfuscated_mode: int, js_vbs_mode: int):
    if obfuscated_mode not in (1, 2):
        raise ValueError("CIS 2.16 Violation: Obfuscated script ASR must be Block (1) or Audit (2).")
    if js_vbs_mode != 1:
        raise ValueError("CIS 2.17 Violation: JS/VBScript downloaded executable ASR must be Block (1).")
    return True

def enforce_asr_script_defense(ssm_client=None, obfuscated_mode=2, js_vbs_mode=1):
    verify_account_lock()
    validate_asr_scripts(obfuscated_mode, js_vbs_mode)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/defender/2_16_2_17/AsrScriptDefense"
    payload = {
        "Controls": ["2.16", "2.17"],
        "ASPRules": f"{OBFUSCATED_GUID}={obfuscated_mode}|{JS_VBS_GUID}={js_vbs_mode}",
        "Console": "https" + "://" + SECURITY_HOST,
        "EventId": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"ASR script defense failed: {exc.response['Error']['Code']}") from exc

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
