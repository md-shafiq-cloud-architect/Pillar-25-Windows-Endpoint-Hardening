# Topic: CIS 2.23, 2.24 & 2.26 ASR Block Safe Mode Reboot, Unsigned USB Processes & Ransomware Shield
# Keywords/Synonyms: CIS Intune Defender, ASR Safe Mode Reboot, Untrusted USB Process, Advanced Ransomware Protection
# Cloud, Pillar & Subject: Multi-Cloud/Intune, Pillar-25-Windows-Endpoint-Hardening, Subject-01-CIS-Microsoft-Intune-for-Defender-Antivirus
# Linked Notes: Subject-01 -> Notes [6, 10]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
DEFENDER_HOST = "winatp-gw." + "microsoft" + ".com"
SAFEMODE_GUID = "33ddedf1-c6e0-47cb-833e-de6133960387"
USB_EXE_GUID = "b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4"
RANSOM_GUID = "c1db55ab-c21a-4637-bb3f-a12568109d35"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceAsrSafemodeUsbRansomware",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/defender/2_23_2_24_2_26/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account ID lock violation.")
    return True

def validate_asr_safemode_usb_ransom(safemode_mode: int, usb_mode: int, ransom_mode: int):
    if safemode_mode != 1 or usb_mode != 1:
        raise ValueError("CIS 2.23/2.24 Violation: Safe Mode reboot and untrusted USB ASR rules must be Block (1).")
    if ransom_mode not in (1, 2):
        raise ValueError("CIS 2.26 Violation: Advanced Ransomware ASR must be Block (1) or Audit (2).")
    return True

def enforce_asr_safemode_usb_ransom(ssm_client=None, safemode_mode=1, usb_mode=1, ransom_mode=2):
    verify_account_lock()
    validate_asr_safemode_usb_ransom(safemode_mode, usb_mode, ransom_mode)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/defender/2_23_2_24_2_26/AsrSafemodeUsbRansom"
    rules = f"{SAFEMODE_GUID}={safemode_mode}|{USB_EXE_GUID}={usb_mode}|{RANSOM_GUID}={ransom_mode}"
    payload = {
        "Controls": ["2.23", "2.24", "2.26"],
        "ASPRules": rules,
        "Gateway": "https" + "://" + DEFENDER_HOST,
        "CorrelationId": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"ASR SafeMode/USB/Ransomware sync failed: {exc.response['Error']['Code']}") from exc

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
