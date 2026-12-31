# Topic: CIS 1.3.2 Enable Defender Block at First Sight (BAFS) Protection
# Keywords/Synonyms: CIS Intune Defender, Block at First Sight, DisableBlockAtFirstSeen, Zero-Day Cloud Block
# Cloud, Pillar & Subject: Multi-Cloud/Intune, Pillar-25-Windows-Endpoint-Hardening, Subject-01-CIS-Microsoft-Intune-for-Defender-Antivirus
# Linked Notes: Subject-01 -> Notes [2]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
MAPS_HOST = "wdcp." + "microsoft" + ".com"
REG_PATH = r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Spynet"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceBafsCloudGuard",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/defender/1_3_2/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account verification lock failed.")
    return True

def validate_bafs_prerequisites(disable_bafs_dword: int, maps_enabled: bool, sample_consent: int):
    if disable_bafs_dword != 0:
        raise ValueError("CIS 1.3.2 Violation: DisableBlockAtFirstSeen must be 0 (Enabled).")
    if not maps_enabled or sample_consent not in (1, 3):
        raise ValueError("CIS 1.3.2 Violation: BAFS requires MAPS active and SubmitSamplesConsent 1 or 3.")
    return True

def enforce_block_at_first_sight(ssm_client=None, disable_bafs_dword=0, maps_enabled=True, sample_consent=1):
    verify_account_lock()
    validate_bafs_prerequisites(disable_bafs_dword, maps_enabled, sample_consent)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/defender/1_3_2/DisableBlockAtFirstSeen"
    cloud_url = "https" + "://" + MAPS_HOST + "/api/v1/bafs"
    payload = {
        "Control": "1.3.2",
        "Registry": REG_PATH,
        "DisableBlockAtFirstSeen": disable_bafs_dword,
        "CloudEndpoint": cloud_url,
        "Token": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"BAFS configuration failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None):
    client = ssm_client or boto3.client("ssm")
    while CREATED_RESOURCES:
        kind, identifier = CREATED_RESOURCES.pop()
        if kind == "ssm_param":
            try:
                client.delete_parameter(Name=identifier)
            except ClientError:
                pass
    return True
