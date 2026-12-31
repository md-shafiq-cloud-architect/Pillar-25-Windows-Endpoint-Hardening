# Topic: CIS 18.7-18.8 PrintNightmare Defense, Windows Protected Print, IPPS TLS Cert Checks & Start Menu Lock
# Keywords/Synonyms: CIS Windows 11 Stand-alone, RedirectionGuardPolicy, RpcAuthnLevelPrivacyEnabled, RequireIpps, SecurityFlagsBlockUnknownCA
# Cloud, Pillar & Subject: Multi-Cloud/GPO, Pillar-25-Windows-Endpoint-Hardening, Subject-03-CIS-Microsoft-Windows-11-Stand-alone
# Linked Notes: Subject-03 -> Notes [29, 30, 31]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
SECURITY_HOST = "security." + "microsoft" + ".com"
REG_PATH = r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\IPP"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforcePrintersProtectedAndIpps",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/win11sa/18_7_8/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account ID lock violation.")
    return True

def validate_printers_and_start(rpc_priv: int, wpp_state: int, req_ipps: int, blk_ca: int, hide_sites: int):
    if rpc_priv != 1 or wpp_state != 1:
        raise ValueError("CIS 18.7.8/18.7.9 Violation: RpcAuthnLevelPrivacyEnabled=1 and WindowsProtectedPrint=1 required.")
    if req_ipps != 1 or blk_ca != 1 or hide_sites != 1:
        raise ValueError("CIS 18.7.14-18/18.8.2 Violation: RequireIpps=1, BlockUnknownCA=1, HideRecommendedSites=1 required.")
    return True

def enforce_printers_and_start(ssm_client=None, rpc_priv=1, wpp_state=1, req_ipps=1, blk_ca=1, hide_sites=1):
    verify_account_lock()
    validate_printers_and_start(rpc_priv, wpp_state, req_ipps, blk_ca, hide_sites)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/win11sa/18_7_8/PrintersAndStartMenu"
    payload = {
        "Controls": [f"18.7.{i}" for i in range(1, 19)] + ["18.8.1.1", "18.8.2"],
        "RegistryPath": REG_PATH,
        "RpcAuthnLevelPrivacyEnabled": rpc_priv,
        "WindowsProtectedPrintGroupPolicyState": wpp_state,
        "RequireIpps": req_ipps,
        "SecurityFlagsBlockUnknownCA": blk_ca,
        "HideRecommendedPersonalizedSites": hide_sites,
        "Portal": "https" + "://" + SECURITY_HOST,
        "TraceId": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"Printers/StartMenu sync failed: {exc.response['Error']['Code']}") from exc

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
