# Topic: CIS 2.10 & 2.13 ASR Block Vulnerable Signed Drivers and LSASS Credential Stealing
# Keywords/Synonyms: CIS Intune Defender, ASR GUID, Vulnerable Signed Drivers, LSASS Mimikatz Block
# Cloud, Pillar & Subject: Multi-Cloud/Intune, Pillar-25-Windows-Endpoint-Hardening, Subject-01-CIS-Microsoft-Intune-for-Defender-Antivirus
# Linked Notes: Subject-01 -> Notes [4, 10]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
MDM_HOST = "graph." + "microsoft" + ".com"
REG_PATH = r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Policy Manager"
DRIVER_GUID = "56a863a9-875e-4185-98a7-b882c64b5ce5"
LSASS_GUID = "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceAsrDriverLsassBlock",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/defender/2_10_2_13/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Unauthorized account context.")
    return True

def validate_asr_driver_lsass(driver_mode: int, lsass_mode: int):
    if driver_mode != 1 or lsass_mode != 1:
        raise ValueError("CIS 2.10/2.13 Violation: Vulnerable Driver and LSASS ASR rules must be Block (1).")
    return True

def enforce_asr_driver_lsass_guard(ssm_client=None, driver_mode=1, lsass_mode=1):
    verify_account_lock()
    validate_asr_driver_lsass(driver_mode, lsass_mode)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/defender/2_10_2_13/AsrDriverAndLsass"
    payload = {
        "Controls": ["2.10", "2.13"],
        "RegistryPath": REG_PATH,
        "ASPRules": f"{DRIVER_GUID}={driver_mode}|{LSASS_GUID}={lsass_mode}",
        "MdmUri": "https" + "://" + MDM_HOST + "/v1.0/deviceManagement",
        "RequestId": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"ASR Driver/LSASS sync error: {exc.response['Error']['Code']}") from exc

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
