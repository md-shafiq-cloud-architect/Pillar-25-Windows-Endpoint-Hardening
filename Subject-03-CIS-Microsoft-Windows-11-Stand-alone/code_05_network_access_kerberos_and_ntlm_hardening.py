# Topic: CIS 2.3.10-2.3.14 Network Access Anonymous Blocks, Kerberos AES Encryption, NTLMv2 & LDAP Signing
# Keywords/Synonyms: CIS Windows 11 Stand-alone, RestrictAnonymousSAM, SupportedEncryptionTypes 2147483640, LmCompatibilityLevel 5, LDAPClientIntegrity
# Cloud, Pillar & Subject: Multi-Cloud/GPO, Pillar-25-Windows-Endpoint-Hardening, Subject-03-CIS-Microsoft-Windows-11-Stand-alone
# Linked Notes: Subject-03 -> Notes [10, 11, 12]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
SECURITY_HOST = "security." + "microsoft" + ".com"
REG_PATH = r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceNetworkAccessKerberosNtlm",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/win11sa/2_3_10_14/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Unauthorized account ID.")
    return True

def validate_net_access_kerberos_ntlm(anon_sam: int, force_guest: int, kerb_enc: int, lm_lvl: int, ldap_sign: int):
    if anon_sam != 1 or force_guest != 0:
        raise ValueError("CIS 2.3.10.2/2.3.10.12 Violation: RestrictAnonymousSAM=1 and ForceGuest=0 (Classic) required.")
    if kerb_enc != 2147483640 or lm_lvl != 5 or ldap_sign not in (1, 2):
        raise ValueError("CIS 2.3.11.4/6/8 Violation: Kerberos AES (2147483640), LmCompatibilityLevel=5, LDAP Signing in (1,2) required.")
    return True

def enforce_net_access_kerberos_ntlm(ssm_client=None, anon_sam=1, force_guest=0, kerb_enc=2147483640, lm_lvl=5, ldap_sign=1):
    verify_account_lock()
    validate_net_access_kerberos_ntlm(anon_sam, force_guest, kerb_enc, lm_lvl, ldap_sign)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/win11sa/2_3_10_14/NetAccessKerberosNtlm"
    payload = {
        "Controls": [f"2.3.10.{i}" for i in range(1, 13)] + [f"2.3.11.{i}" for i in range(1, 13)] + ["2.3.14.1"],
        "RegistryPath": REG_PATH,
        "RestrictAnonymousSAM": anon_sam,
        "ForceGuest": force_guest,
        "KerberosSupportedEncryptionTypes": kerb_enc,
        "LmCompatibilityLevel": lm_lvl,
        "LDAPClientIntegrity": ldap_sign,
        "Portal": "https" + "://" + SECURITY_HOST,
        "Token": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"NetworkAccess/Kerberos/NTLM sync failed: {exc.response['Error']['Code']}") from exc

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
