# Topic: CIS 2.1 & 2.4 Allow Archive Scanning (.zip/.rar/.7z/.iso) and Email Scanning (.pst/.mbx)
# Keywords/Synonyms: CIS Intune Defender, AllowArchiveScanning, AllowEmailScanning, Archive and Email Malware Scan
# Cloud, Pillar & Subject: Multi-Cloud/Intune, Pillar-25-Windows-Endpoint-Hardening, Subject-01-CIS-Microsoft-Intune-for-Defender-Antivirus
# Linked Notes: Subject-01 -> Notes [3]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
MDM_HOST = "manage." + "microsoft" + ".com"
REG_PATH = r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Policy Manager"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceArchiveEmailScan",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/defender/2_1_2_4/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Unauthorized account detected.")
    return True

def validate_archive_email_rules(allow_archive: int, allow_email: int):
    if allow_archive != 1 or allow_email != 1:
        raise ValueError("CIS 2.1/2.4 Violation: Both AllowArchiveScanning and AllowEmailScanning must be 1.")
    return True

def enforce_archive_email_scanning(ssm_client=None, allow_archive=1, allow_email=1):
    verify_account_lock()
    validate_archive_email_rules(allow_archive, allow_email)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/defender/2_1_2_4/ArchiveAndEmailScan"
    policy_doc = {
        "Controls": ["2.1", "2.4"],
        "RegistryPath": REG_PATH,
        "AllowArchiveScanning": allow_archive,
        "AllowEmailScanning": allow_email,
        "Formats": [".zip", ".rar", ".7z", ".iso", ".pst", ".dbx", ".mbx"],
        "MdmHost": "https" + "://" + MDM_HOST,
        "TraceId": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(policy_doc), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"Archive/Email scan sync failed: {exc.response['Error']['Code']}") from exc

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
