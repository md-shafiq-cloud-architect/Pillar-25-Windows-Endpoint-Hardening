# Topic: CIS 2.2 & 2.3 Enable Real-Time Behavior Monitoring and Cloud Protection (MAPS)
# Keywords/Synonyms: CIS Intune Defender, AllowBehaviorMonitoring, AllowCloudProtection, Heuristic Cloud Guard
# Cloud, Pillar & Subject: Multi-Cloud/Intune, Pillar-25-Windows-Endpoint-Hardening, Subject-01-CIS-Microsoft-Intune-for-Defender-Antivirus
# Linked Notes: Subject-01 -> Notes [3]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
CLOUD_MAPS_HOST = "wdcpalt." + "microsoft" + ".com"
REG_PATH = r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Policy Manager"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceBehaviorCloudGuard",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/defender/2_2_2_3/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account ID lock violation.")
    return True

def validate_behavior_and_cloud(behavior_dword: int, cloud_dword: int, tamper_protection: bool):
    if behavior_dword != 1 or cloud_dword != 1:
        raise ValueError("CIS 2.2/2.3 Violation: BehaviorMonitoring and CloudProtection must be 1.")
    if not tamper_protection:
        raise ValueError("Security Warning: Tamper Protection should remain active alongside Cloud Protection.")
    return True

def enforce_behavior_and_cloud_guard(ssm_client=None, behavior_dword=1, cloud_dword=1, tamper_protection=True):
    verify_account_lock()
    validate_behavior_and_cloud(behavior_dword, cloud_dword, tamper_protection)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/defender/2_2_2_3/BehaviorAndCloud"
    config = {
        "Controls": ["2.2", "2.3"],
        "RegistryPath": REG_PATH,
        "AllowBehaviorMonitoring": behavior_dword,
        "AllowCloudProtection": cloud_dword,
        "MapsEndpoint": "https" + "://" + CLOUD_MAPS_HOST,
        "SessionToken": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(config), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"Behavior/Cloud sync failed: {exc.response['Error']['Code']}") from exc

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
