# Topic: CIS 2.14 & 2.15 ASR Block Email Executables and Untrusted Prevalence/Age Executables
# Keywords/Synonyms: CIS Intune Defender, ASR Email Executable, Prevalence Age Trusted List
# Cloud, Pillar & Subject: Multi-Cloud/Intune, Pillar-25-Windows-Endpoint-Hardening, Subject-01-CIS-Microsoft-Intune-for-Defender-Antivirus
# Linked Notes: Subject-01 -> Notes [4, 5]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
CLOUD_HOST = "wdcp." + "microsoft" + ".com"
EMAIL_EXE_GUID = "be9ba2d9-53ea-4cdc-84e5-9b1eeee46550"
PREVALENCE_GUID = "01443614-cd74-433a-b99e-2ecdc07bfc25"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceAsrEmailPrevalenceGuard",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/defender/2_14_2_15/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account ID lock rejected caller.")
    return True

def validate_asr_email_prevalence(email_mode: int, prevalence_mode: int):
    if email_mode != 1:
        raise ValueError("CIS 2.14 Violation: Email executable ASR rule must be Block (1).")
    if prevalence_mode not in (1, 2):
        raise ValueError("CIS 2.15 Violation: Prevalence/Age executable ASR must be Block (1) or Audit (2).")
    return True

def enforce_asr_email_prevalence(ssm_client=None, email_mode=1, prevalence_mode=2):
    verify_account_lock()
    validate_asr_email_prevalence(email_mode, prevalence_mode)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/defender/2_14_2_15/AsrEmailPrevalence"
    payload = {
        "Controls": ["2.14", "2.15"],
        "ASPRules": f"{EMAIL_EXE_GUID}={email_mode}|{PREVALENCE_GUID}={prevalence_mode}",
        "CloudEndpoint": "https" + "://" + CLOUD_HOST,
        "RunId": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"ASR Email/Prevalence failed: {exc.response['Error']['Code']}") from exc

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
