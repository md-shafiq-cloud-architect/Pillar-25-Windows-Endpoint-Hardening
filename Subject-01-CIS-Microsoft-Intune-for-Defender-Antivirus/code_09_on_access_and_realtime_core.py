# Topic: CIS 2.6 & 2.7 Allow On Access Protection and Real-Time Monitoring Core Engine
# Keywords/Synonyms: CIS Intune Defender, AllowOnAccessProtection, AllowRealtimeMonitoring, Defender Heartbeat
# Cloud, Pillar & Subject: Multi-Cloud/Intune, Pillar-25-Windows-Endpoint-Hardening, Subject-01-CIS-Microsoft-Intune-for-Defender-Antivirus
# Linked Notes: Subject-01 -> Notes [3]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
DEFENDER_CORE_HOST = "winatp-gw." + "microsoft" + ".com"
REG_PATH = r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Policy Manager"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceCoreRealtimeHeartbeat",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/defender/2_6_2_7/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock rejected caller.")
    return True

def validate_core_realtime(on_access_dword: int, realtime_dword: int):
    if on_access_dword != 1 or realtime_dword != 1:
        raise ValueError("CIS 2.6/2.7 Violation: AllowOnAccessProtection and AllowRealtimeMonitoring must be 1.")
    return True

def enforce_core_realtime_engine(ssm_client=None, on_access_dword=1, realtime_dword=1):
    verify_account_lock()
    validate_core_realtime(on_access_dword, realtime_dword)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/defender/2_6_2_7/CoreRealtimeEngine"
    state = {
        "Controls": ["2.6", "2.7"],
        "RegistryPath": REG_PATH,
        "AllowOnAccessProtection": on_access_dword,
        "AllowRealtimeMonitoring": realtime_dword,
        "Gateway": "https" + "://" + DEFENDER_CORE_HOST,
        "CorrelationId": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(state), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"Core realtime sync failed: {exc.response['Error']['Code']}") from exc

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
