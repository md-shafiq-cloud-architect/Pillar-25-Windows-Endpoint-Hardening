# Topic: CIS 49.1-49.24 Local Policies Security Options (Disable Guest, Inactivity Lock, SMB Signing, SAM & NTLMv2)
# Keywords/Synonyms: CIS Intune Windows 11, InactivityTimeoutSecs, RequireSecuritySignature, RestrictAnonymousSAM, LmCompatibilityLevel 5
# Cloud, Pillar & Subject: Multi-Cloud/Intune, Pillar-25-Windows-Endpoint-Hardening, Subject-02-CIS-Microsoft-Intune-for-Windows-11
# Linked Notes: Subject-02 -> Notes [31, 32, 33, 34]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
INTUNE_HOST = "endpoint." + "microsoft" + ".com"
REG_PATH = r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceLocalSecOptionsNtlm",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/win11/49_1_24/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch.")
    return True

def validate_local_sec_ntlm(inact_sec: int, smb_sign: int, anon_sam: int, lm_level: int, ntlm_sec: int):
    if not (1 <= inact_sec <= 900) or smb_sign != 1 or anon_sam != 1:
        raise ValueError("CIS 49.8/49.12/49.15 Violation: Inactivity<=900s (not 0), SmbSigning=1, RestrictAnonymousSAM=1 required.")
    if lm_level != 5 or ntlm_sec != 537395200:
        raise ValueError("CIS 49.21-49.23 Violation: LmCompatibilityLevel=5 (NTLMv2 only) and 128-bit NTLMSSP (537395200) required.")
    return True

def enforce_local_sec_ntlm(ssm_client=None, inact_sec=900, smb_sign=1, anon_sam=1, lm_level=5, ntlm_sec=537395200):
    verify_account_lock()
    validate_local_sec_ntlm(inact_sec, smb_sign, anon_sam, lm_level, ntlm_sec)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/win11/49_1_24/LocalSecOptionsNtlm"
    payload = {
        "Controls": [f"49.{i}" for i in range(1, 25)],
        "RegistryPath": REG_PATH,
        "InactivityTimeoutSecs": inact_sec,
        "RequireSecuritySignature": smb_sign,
        "RestrictAnonymousSAM": anon_sam,
        "LmCompatibilityLevel": lm_level,
        "NTLMMinSessionSec": ntlm_sec,
        "Portal": "https" + "://" + INTUNE_HOST,
        "Token": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"LocalSec/NTLM sync failed: {exc.response['Error']['Code']}") from exc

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
