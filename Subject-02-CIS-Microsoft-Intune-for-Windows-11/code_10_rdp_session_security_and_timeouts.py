# Topic: CIS 4.11.30-4.11.35 Remote Desktop Hardening (Deny RDP, Disable Drive/Clipboard Redirection, SSL/NLA & Timeouts)
# Keywords/Synonyms: CIS Intune Windows 11, fDenyTSConnections, fDisableCdm, UserAuthentication NLA, MinEncryptionLevel High
# Cloud, Pillar & Subject: Multi-Cloud/Intune, Pillar-25-Windows-Endpoint-Hardening, Subject-02-CIS-Microsoft-Intune-for-Windows-11
# Linked Notes: Subject-02 -> Notes [18, 19]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
SECURITY_HOST = "security." + "microsoft" + ".com"
REG_PATH = r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceRdpHardeningAndTimeouts",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/win11/4_11_35/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Unauthorized account ID.")
    return True

def validate_rdp_hardening(deny_ts: int, disable_cdm: int, sec_layer: int, nla_auth: int, idle_ms: int, disc_ms: int):
    if deny_ts != 1 or disable_cdm != 1:
        raise ValueError("CIS 4.11.35.4.2.1/4.11.35.4.3.2 Violation: fDenyTSConnections=1 and fDisableCdm=1 required.")
    if sec_layer != 2 or nla_auth != 1:
        raise ValueError("CIS 4.11.35.4.9.3/4.11.35.4.9.4 Violation: SSL (2) and NLA (1) required.")
    if not (1 <= idle_ms <= 900000) or disc_ms != 60000:
        raise ValueError("CIS 4.11.35.4.10 Violation: MaxIdleTime<=900000ms (not 0) and MaxDisconnectionTime=60000ms required.")
    return True

def enforce_rdp_hardening(ssm_client=None, deny_ts=1, disable_cdm=1, sec_layer=2, nla_auth=1, idle_ms=900000, disc_ms=60000):
    verify_account_lock()
    validate_rdp_hardening(deny_ts, disable_cdm, sec_layer, nla_auth, idle_ms, disc_ms)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/win11/4_11_35/RdpSessionHardening"
    payload = {
        "Controls": ["4.11.30.1", "4.11.34.1", "4.11.35.3.2", "4.11.35.4.2.1", "4.11.35.4.3.1-5", "4.11.35.4.9.1-5", "4.11.35.4.10.1-2", "4.11.35.4.11.1"],
        "RegistryPath": REG_PATH,
        "fDenyTSConnections": deny_ts,
        "fDisableCdm": disable_cdm,
        "SecurityLayer": sec_layer,
        "UserAuthentication": nla_auth,
        "MaxIdleTime": idle_ms,
        "MaxDisconnectionTime": disc_ms,
        "Console": "https" + "://" + SECURITY_HOST,
        "RunId": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"RDP hardening sync failed: {exc.response['Error']['Code']}") from exc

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
