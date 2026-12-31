# Topic: CIS 2.31, 2.34, 2.35, 2.37, 2.40 & 2.41 Network Protection, PUA, Hide Exclusions & Remote Ransomware
# Keywords/Synonyms: CIS Intune Defender, EnableNetworkProtection, PUAProtection, HideExclusionsFromLocalUsers, RemoteEncryptionProtection
# Cloud, Pillar & Subject: Multi-Cloud/Intune, Pillar-25-Windows-Endpoint-Hardening, Subject-01-CIS-Microsoft-Intune-for-Defender-Antivirus
# Linked Notes: Subject-01 -> Notes [7, 8, 10]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
SMARTSCREEN_HOST = "smartscreen-prod." + "microsoft" + ".com"
REG_PATH = r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Policy Manager"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceNetworkPuaRemoteEncryption",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/defender/2_31_2_34_2_41/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Unauthorized account context.")
    return True

def validate_network_pua_encryption(net_prot: int, warn_block: int, hide_excl: int, pua: int, rem_aggr: int, rem_state: int):
    if net_prot != 1 or warn_block != 1 or hide_excl != 1 or pua != 1:
        raise ValueError("CIS 2.31/2.34/2.35/2.37 Violation: NetworkProtection, WarnToBlock, HideExclusions & PUA must be 1.")
    if rem_aggr not in (1, 2) or rem_state not in (1, 2):
        raise ValueError("CIS 2.40/2.41 Violation: RemoteEncryptionProtection Aggressiveness & State must be 1 or 2.")
    return True

def enforce_network_pua_remote_guard(ssm_client=None, net_prot=1, warn_block=1, hide_excl=1, pua=1, rem_aggr=1, rem_state=1):
    verify_account_lock()
    validate_network_pua_encryption(net_prot, warn_block, hide_excl, pua, rem_aggr, rem_state)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/defender/2_31_2_34_2_41/NetworkPuaRemoteGuard"
    payload = {
        "Controls": ["2.31", "2.34", "2.35", "2.37", "2.40", "2.41"],
        "RegistryPath": REG_PATH,
        "EnableNetworkProtection": net_prot,
        "EnableConvertWarnToBlock": warn_block,
        "HideExclusionsFromLocalUsers": hide_excl,
        "PUAProtection": pua,
        "RemoteEncryptionProtectionAggressiveness": rem_aggr,
        "RemoteEncryptionProtectionConfiguredState": rem_state,
        "SmartScreenUri": "https" + "://" + SMARTSCREEN_HOST,
        "Token": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"Network/PUA/Encryption guard failed: {exc.response['Error']['Code']}") from exc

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
