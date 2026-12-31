# Topic: CIS 45.1-45.7, 46.1-46.7 & 47.1 Lanman Server/Workstation SMB 3.1.1, Auth Rate Limiter & Guest Block
# Keywords/Synonyms: CIS Intune Windows 11, MinSmb2Dialect 785, AuthRateLimiter, AllowInsecureGuestAuth, RequireEncryption
# Cloud, Pillar & Subject: Multi-Cloud/Intune, Pillar-25-Windows-Endpoint-Hardening, Subject-02-CIS-Microsoft-Intune-for-Windows-11
# Linked Notes: Subject-02 -> Notes [29, 30, 31]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
GRAPH_HOST = "graph." + "microsoft" + ".com"
REG_PATH = r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceLanmanSmb311AndRateLimit",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/win11/45_46_47/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Unauthorized account context.")
    return True

def validate_lanman_smb(rate_ms: int, mailslots: int, min_smb: int, guest_auth: int, req_enc: int):
    if rate_ms < 2000 or mailslots != 0 or min_smb != 785:
        raise ValueError("CIS 45.4-45.7 Violation: AuthRateLimiter>=2000ms, EnableMailslots=0, MinSmb2Dialect=785 (3.1.1) required.")
    if guest_auth != 0 or req_enc != 1:
        raise ValueError("CIS 46.4/46.7 Violation: AllowInsecureGuestAuth=0 and RequireEncryption=1 required.")
    return True

def enforce_lanman_smb_hardening(ssm_client=None, rate_ms=2000, mailslots=0, min_smb=785, guest_auth=0, req_enc=1):
    verify_account_lock()
    validate_lanman_smb(rate_ms, mailslots, min_smb, guest_auth, req_enc)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/win11/45_46_47/LanmanSmbHardening"
    payload = {
        "Controls": ["45.1-7", "46.1-7", "47.1"],
        "RegistryPath": REG_PATH,
        "InvalidAuthenticationDelayTimeInMs": rate_ms,
        "EnableMailslots": mailslots,
        "MinSmb2Dialect": min_smb,
        "AllowInsecureGuestAuth": guest_auth,
        "RequireEncryption": req_enc,
        "GraphUri": "https" + "://" + GRAPH_HOST,
        "RunId": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"Lanman SMB sync failed: {exc.response['Error']['Code']}") from exc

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
