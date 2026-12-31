# Topic: CIS 4.4.1-4.4.5 MS Security Guide (UAC Network Token, SMBv1 Disable, SEHOP & WDigest)
# Keywords/Synonyms: CIS Intune Windows 11, LocalAccountTokenFilterPolicy, mrxsmb10, SEHOP, WDigest UseLogonCredential
# Cloud, Pillar & Subject: Multi-Cloud/Intune, Pillar-25-Windows-Endpoint-Hardening, Subject-02-CIS-Microsoft-Intune-for-Windows-11
# Linked Notes: Subject-02 -> Notes [3]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
INTUNE_HOST = "endpoint." + "microsoft" + ".com"
REG_PATH = r"HKLM\SYSTEM\CurrentControlSet\Services"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceMsSecurityGuideCore",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/win11/4_4/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account ID lock violation.")
    return True

def validate_ms_security_guide(uac_token: int, smb1_client: int, smb1_srv: int, sehop_dis: int, wdigest: int):
    if uac_token != 0 or smb1_client != 4 or smb1_srv != 0:
        raise ValueError("CIS 4.4.1-4.4.3 Violation: UAC token filter=0, mrxsmb10=4, and SMB1=0 required.")
    if sehop_dis != 0 or wdigest != 0:
        raise ValueError("CIS 4.4.4/4.4.5 Violation: SEHOP must be enabled (0) and WDigest disabled (0).")
    return True

def enforce_ms_security_guide(ssm_client=None, uac_token=0, smb1_client=4, smb1_srv=0, sehop_dis=0, wdigest=0):
    verify_account_lock()
    validate_ms_security_guide(uac_token, smb1_client, smb1_srv, sehop_dis, wdigest)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/win11/4_4/MsSecurityGuideCore"
    payload = {
        "Controls": ["4.4.1", "4.4.2", "4.4.3", "4.4.4", "4.4.5"],
        "RegistryBase": REG_PATH,
        "LocalAccountTokenFilterPolicy": uac_token,
        "Mrxsmb10Start": smb1_client,
        "LanmanSMB1": smb1_srv,
        "DisableExceptionChainValidation": sehop_dis,
        "UseLogonCredential": wdigest,
        "Portal": "https" + "://" + INTUNE_HOST,
        "Token": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"MS Security Guide sync error: {exc.response['Error']['Code']}") from exc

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
