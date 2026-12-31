# Topic: CIS 4.10.20-4.10.44 Internet Comm Block, Custom SSP LSASS Block, Logon Privacy, RPC & NTP Time
# Keywords/Synonyms: CIS Intune Windows 11, AllowCustomSSPsAPs, DontDisplayNetworkSelectionUI, RestrictRemoteClients, NtpClient
# Cloud, Pillar & Subject: Multi-Cloud/Intune, Pillar-25-Windows-Endpoint-Hardening, Subject-02-CIS-Microsoft-Intune-for-Windows-11
# Linked Notes: Subject-02 -> Notes [8, 9, 10, 11, 12]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
MDM_HOST = "manage." + "microsoft" + ".com"
REG_PATH = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\System"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceLogonLsassAndRpc",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/win11/4_10_20_44/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account ID lock violation.")
    return True

def validate_logon_lsass_rpc(custom_ssp: int, block_pin: int, wake_pwd: int, rpc_auth: int, ntp_srv: int):
    if custom_ssp != 0 or block_pin != 0 or wake_pwd != 1:
        raise ValueError("CIS 4.10.24/4.10.26/4.10.29 Violation: CustomSSP=0, ConveniencePIN=0, WakePassword=1 required.")
    if rpc_auth != 1 or ntp_srv != 0:
        raise ValueError("CIS 4.10.31/4.10.44 Violation: RestrictRemoteClients=1 and NtpServer=0 required.")
    return True

def enforce_logon_lsass_rpc(ssm_client=None, custom_ssp=0, block_pin=0, wake_pwd=1, rpc_auth=1, ntp_srv=0):
    verify_account_lock()
    validate_logon_lsass_rpc(custom_ssp, block_pin, wake_pwd, rpc_auth, ntp_srv)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/win11/4_10_20_44/LogonLsassRpcTime"
    payload = {
        "Controls": ["4.10.20.1.1-13", "4.10.23.1", "4.10.24.1", "4.10.26.1-7", "4.10.29.5.1-2", "4.10.30.1-2", "4.10.31.1-2", "4.10.44.1.1-2"],
        "RegistryPath": REG_PATH,
        "AllowCustomSSPsAPs": custom_ssp,
        "AllowDomainPINLogon": block_pin,
        "WakeRequirePassword": wake_pwd,
        "RestrictRemoteClients": rpc_auth,
        "NtpServerEnabled": ntp_srv,
        "MdmUri": "https" + "://" + MDM_HOST,
        "Token": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"Logon/LSASS/RPC sync error: {exc.response['Error']['Code']}") from exc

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
