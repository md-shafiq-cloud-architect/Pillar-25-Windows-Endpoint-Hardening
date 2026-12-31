# Topic: CIS 68.1, 69.1-69.5, 73.1-73.4, 75.1, 77.1.1-77.1.4 & 80.1 IPPS, Privacy, Enhanced Phishing & Disable Sudo
# Keywords/Synonyms: CIS Intune Windows 11, RequireIpps, Enhanced Phishing Protection, NotifyMalicious, Disable Sudo
# Cloud, Pillar & Subject: Multi-Cloud/Intune, Pillar-25-Windows-Endpoint-Hardening, Subject-02-CIS-Microsoft-Intune-for-Windows-11
# Linked Notes: Subject-02 -> Notes [36, 37]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
GRAPH_HOST = "graph." + "microsoft" + ".com"
REG_PATH = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WTDS\Components"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforcePrivacyPhishingAndSudoBlock",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/win11/68_80/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Unauthorized caller account.")
    return True

def validate_privacy_phishing_sudo(req_ipps: int, idx_enc: int, phish_mal: int, phish_svc: int, sudo_on: int):
    if req_ipps != 1 or idx_enc != 0:
        raise ValueError("CIS 68.1/73.2 Violation: RequireIpps=1 and AllowIndexingEncryptedStoresOrItems=0 required.")
    if phish_mal != 1 or phish_svc != 1 or sudo_on != 0:
        raise ValueError("CIS 77.1.1-4/80.1 Violation: Enhanced Phishing=1 and Sudo Enabled=0 (Disabled) required.")
    return True

def enforce_privacy_phishing_sudo(ssm_client=None, req_ipps=1, idx_enc=0, phish_mal=1, phish_svc=1, sudo_on=0):
    verify_account_lock()
    validate_privacy_phishing_sudo(req_ipps, idx_enc, phish_mal, phish_svc, sudo_on)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/win11/68_80/PrivacyPhishingSudo"
    payload = {
        "Controls": ["68.1", "69.1-5", "73.1-4", "75.1", "77.1.1-4", "80.1"],
        "RegistryPath": REG_PATH,
        "RequireIpps": req_ipps,
        "AllowIndexingEncryptedStores": idx_enc,
        "NotifyMalicious": phish_mal,
        "PhishingServiceEnabled": phish_svc,
        "SudoEnabled": sudo_on,
        "GraphUri": "https" + "://" + GRAPH_HOST,
        "RunId": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"Privacy/Phishing/Sudo sync failed: {exc.response['Error']['Code']}") from exc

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
