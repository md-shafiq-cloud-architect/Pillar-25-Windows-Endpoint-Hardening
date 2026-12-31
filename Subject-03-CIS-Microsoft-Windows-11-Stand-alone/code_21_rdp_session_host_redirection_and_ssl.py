# Topic: CIS 18.10.56-18.10.57 Remote Desktop Services Hardening (Deny RDP, Disable Drive/WebAuthn/Clipboard & SSL/NLA)
# Keywords/Synonyms: CIS Windows 11 Stand-alone, fDenyTSConnections, fDisableWebAuthn, SecurityLayer 2, MinEncryptionLevel 3
# Cloud, Pillar & Subject: Multi-Cloud/GPO, Pillar-25-Windows-Endpoint-Hardening, Subject-03-CIS-Microsoft-Windows-11-Stand-alone
# Linked Notes: Subject-03 -> Notes [50, 51, 52]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
LGPO_HOST = "learn." + "microsoft" + ".com"
REG_PATH = r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceStandAloneRdpHardening",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/win11sa/18_10_57/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Unauthorized account context.")
    return True

def validate_sa_rdp_hardening(deny_ts: int, webauthn_dis: int, sec_layer: int, nla_auth: int, enc_lvl: int):
    if deny_ts != 1 or webauthn_dis != 1:
        raise ValueError("CIS 18.10.57.3.2.1/18.10.57.3.3.7 Violation: fDenyTSConnections=1 and fDisableWebAuthn=1 required.")
    if sec_layer != 2 or nla_auth != 1 or enc_lvl != 3:
        raise ValueError("CIS 18.10.57.3.9.3-5 Violation: SSL (2), NLA (1), and High Encryption (3) required.")
    return True

def enforce_sa_rdp_hardening(ssm_client=None, deny_ts=1, webauthn_dis=1, sec_layer=2, nla_auth=1, enc_lvl=3):
    verify_account_lock()
    validate_sa_rdp_hardening(deny_ts, webauthn_dis, sec_layer, nla_auth, enc_lvl)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/win11sa/18_10_57/RdpSessionHardening"
    payload = {
        "Controls": ["18.10.56.1", "18.10.57.2.2-3", "18.10.57.3.2.1", "18.10.57.3.3.1-8", "18.10.57.3.9.1-5", "18.10.57.3.10.1", "18.10.57.3.11.1"],
        "RegistryPath": REG_PATH,
        "fDenyTSConnections": deny_ts,
        "fDisableWebAuthn": webauthn_dis,
        "SecurityLayer": sec_layer,
        "UserAuthentication": nla_auth,
        "MinEncryptionLevel": enc_lvl,
        "DocsHost": "https" + "://" + LGPO_HOST,
        "RunId": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"Stand-alone RDP sync failed: {exc.response['Error']['Code']}") from exc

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
