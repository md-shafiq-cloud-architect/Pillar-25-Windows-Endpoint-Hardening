# Topic: CIS 2.28, 2.29 & 2.47 Cloud Block Level (High+), Extended Timeout & Sample Consent
# Keywords/Synonyms: CIS Intune Defender, MpCloudBlockLevel, MpBafsExtendedTimeout, SubmitSamplesConsent
# Cloud, Pillar & Subject: Multi-Cloud/Intune, Pillar-25-Windows-Endpoint-Hardening, Subject-01-CIS-Microsoft-Intune-for-Defender-Antivirus
# Linked Notes: Subject-01 -> Notes [6, 7, 8, 9]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
MAPS_CLOUD_HOST = "wdcpalt." + "microsoft" + ".com"
REG_PATH = r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\MpEngine"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceCloudBlockAggressiveness",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/defender/2_28_2_29_2_47/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account verification failed.")
    return True

def validate_cloud_block_params(block_level: int, ext_timeout_sec: int, sample_consent: int):
    if block_level not in (2, 4, 6):
        raise ValueError("CIS 2.28 Violation: MpCloudBlockLevel must be 2 (High), 4 (High+), or 6 (Zero Tolerance).")
    if not (1 <= ext_timeout_sec <= 50):
        raise ValueError("CIS 2.29 Violation: MpBafsExtendedTimeout must be between 1 and 50 seconds (not 0).")
    if sample_consent not in (1, 3):
        raise ValueError("CIS 2.47 Violation: SubmitSamplesConsent must be 1 (Safe) or 3 (All).")
    return True

def enforce_cloud_block_tuning(ssm_client=None, block_level=2, ext_timeout_sec=30, sample_consent=1):
    verify_account_lock()
    validate_cloud_block_params(block_level, ext_timeout_sec, sample_consent)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/defender/2_28_2_29_2_47/CloudBlockTuning"
    payload = {
        "Controls": ["2.28", "2.29", "2.47"],
        "RegistryPath": REG_PATH,
        "MpCloudBlockLevel": block_level,
        "MpBafsExtendedTimeout": ext_timeout_sec,
        "SubmitSamplesConsent": sample_consent,
        "MapsEndpoint": "https" + "://" + MAPS_CLOUD_HOST,
        "Uuid": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"Cloud block tuning failed: {exc.response['Error']['Code']}") from exc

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
