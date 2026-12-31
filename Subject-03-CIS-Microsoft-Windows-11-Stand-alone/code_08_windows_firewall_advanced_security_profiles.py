# Topic: CIS 9.1.1-9.3.7 Windows Defender Firewall with Advanced Security (Domain, Private & Public Profiles)
# Keywords/Synonyms: CIS Windows 11 Stand-alone, EnableFirewall, DefaultInboundAction Block, AllowLocalPolicyMerge, domainfw privatefw publicfw
# Cloud, Pillar & Subject: Multi-Cloud/GPO, Pillar-25-Windows-Endpoint-Hardening, Subject-03-CIS-Microsoft-Windows-11-Stand-alone
# Linked Notes: Subject-03 -> Notes [18, 19, 20]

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
            "Sid": "EnforceFirewallAdvancedSecurity",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/win11sa/9/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account ID lock violation.")
    return True

def validate_firewall_profiles(fw_state: int, inbound_blk: int, pub_local_rules: int, log_kb: int, log_drop: int):
    if fw_state != 1 or inbound_blk != 1 or pub_local_rules != 0:
        raise ValueError("CIS 9.1-9.3 Violation: Firewall=1, DefaultInboundAction=1 (Block), PublicLocalMerge=0 required.")
    if log_kb < 16384 or log_drop != 1:
        raise ValueError("CIS 9.1.5-9.3.7 Violation: LogFileSize>=16384KB and LogDroppedPackets=1 required.")
    return True

def enforce_firewall_advanced_security(ssm_client=None, fw_state=1, inbound_blk=1, pub_local_rules=0, log_kb=16384, log_drop=1):
    verify_account_lock()
    validate_firewall_profiles(fw_state, inbound_blk, pub_local_rules, log_kb, log_drop)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/win11sa/9/FirewallAdvancedSecurity"
    payload = {
        "Controls": ["9.1.1-7", "9.2.1-7", "9.3.1-7"],
        "RegistryPath": REG_PATH,
        "EnableFirewall": fw_state,
        "DefaultInboundAction": inbound_blk,
        "PublicAllowLocalPolicyMerge": pub_local_rules,
        "LogFileSizeKB": log_kb,
        "LogDroppedPackets": log_drop,
        "LogFiles": ["domainfw.log", "privatefw.log", "publicfw.log"],
        "Portal": "https" + "://" + SECURITY_HOST,
        "Uuid": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"Firewall sync failed: {exc.response['Error']['Code']}") from exc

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
