# Topic: CIS 18.9.29-18.9.54 Logon Lock, Connected Standby & S1-S3 Sleep Block, RPC Auth & Disable Sudo
# Keywords/Synonyms: CIS Windows 11 Stand-alone, AllowDomainPINLogon, ConnectedStandby 0, RestrictRemoteClients 1, Sudo Enabled 0
# Cloud, Pillar & Subject: Multi-Cloud/GPO, Pillar-25-Windows-Endpoint-Hardening, Subject-03-CIS-Microsoft-Windows-11-Stand-alone
# Linked Notes: Subject-03 -> Notes [36, 37, 38, 39]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
SECURITY_HOST = "security." + "microsoft" + ".com"
REG_PATH = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\Sudo"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceSleepRpcAndSudoBlock",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/win11sa/18_9_29_54/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Unauthorized account ID.")
    return True

def validate_sleep_rpc_sudo(conn_standby: int, s1_s3_sleep: int, rpc_restrict: int, sudo_on: int):
    if conn_standby != 0 or s1_s3_sleep != 0:
        raise ValueError("CIS 18.9.35.6.1-4 Violation: Connected-standby network=0 and S1-S3 sleep states=0 required.")
    if rpc_restrict != 1 or sudo_on != 0:
        raise ValueError("CIS 18.9.38.2/18.9.54 Violation: RestrictRemoteClients=1 and Sudo Enabled=0 required.")
    return True

def enforce_sleep_rpc_sudo(ssm_client=None, conn_standby=0, s1_s3_sleep=0, rpc_restrict=1, sudo_on=0):
    verify_account_lock()
    validate_sleep_rpc_sudo(conn_standby, s1_s3_sleep, rpc_restrict, sudo_on)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/win11sa/18_9_29_54/SleepRpcAndSudo"
    payload = {
        "Controls": ["18.9.29.1-4", "18.9.33.1-2", "18.9.35.6.1-6", "18.9.37.1-2", "18.9.38.1-2", "18.9.49.5.1", "18.9.49.11.1", "18.9.51.1", "18.9.53.1.1", "18.9.54"],
        "RegistryPath": REG_PATH,
        "ConnectedStandbyNetwork": conn_standby,
        "StandbyStatesS1S3": s1_s3_sleep,
        "RestrictRemoteClients": rpc_restrict,
        "SudoEnabled": sudo_on,
        "Portal": "https" + "://" + SECURITY_HOST,
        "Token": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"Sleep/RPC/Sudo sync failed: {exc.response['Error']['Code']}") from exc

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
