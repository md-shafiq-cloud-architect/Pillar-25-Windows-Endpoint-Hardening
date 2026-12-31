# Topic: CIS 37.1-37.23 Windows Defender Firewall Hardening (Domain, Private & Public Profiles + Logging)
# Keywords/Synonyms: CIS Intune Windows 11, EnableFirewall, DefaultInboundAction Block, AllowLocalPolicyMerge, LogFileSize 16384
# Cloud, Pillar & Subject: Multi-Cloud/Intune, Pillar-25-Windows-Endpoint-Hardening, Subject-02-CIS-Microsoft-Intune-for-Windows-11
# Linked Notes: Subject-02 -> Notes [27, 28, 29]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
SECURITY_HOST = "security." + "microsoft" + ".com"
REG_PATH = r"HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceAllFirewallProfiles",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/win11/37/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account ID lock violation.")
    return True

def validate_firewall_profiles(fw_on: int, inbound_blk: int, pub_merge: int, log_drop: int, log_kb: int):
    if fw_on != 1 or inbound_blk != 1 or pub_merge != 0:
        raise ValueError("CIS 37.1-37.18 Violation: Firewall=1, DefaultInboundAction=1 (Block), PublicMerge=0 required.")
    if log_drop != 1 or log_kb < 16384:
        raise ValueError("CIS 37.4-37.23 Violation: LogDroppedPackets=1 and LogFileSize>=16384KB required across all profiles.")
    return True

def enforce_firewall_profiles(ssm_client=None, fw_on=1, inbound_blk=1, pub_merge=0, log_drop=1, log_kb=16384):
    verify_account_lock()
    validate_firewall_profiles(fw_on, inbound_blk, pub_merge, log_drop, log_kb)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/win11/37/FirewallAllProfiles"
    payload = {
        "Controls": [f"37.{i}" for i in range(1, 24)],
        "RegistryPath": REG_PATH,
        "Profiles": ["DomainProfile", "StandardProfile", "PublicProfile"],
        "EnableFirewall": fw_on,
        "DefaultInboundAction": inbound_blk,
        "AllowLocalPolicyMergePublic": pub_merge,
        "LogDroppedPackets": log_drop,
        "LogFileSizeKB": log_kb,
        "Console": "https" + "://" + SECURITY_HOST,
        "CorrelationId": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"Firewall profiles sync failed: {exc.response['Error']['Code']}") from exc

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
