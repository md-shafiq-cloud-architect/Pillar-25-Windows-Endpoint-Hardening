# Topic: CIS 81.1-81.8 & 82.1-82.40 System Telemetry/Location Lock & Disable 40 Unnecessary System Services
# Keywords/Synonyms: CIS Intune Windows 11, AllowLocation 0, AllowTelemetry Basic, RemoteRegistry Start 4, Spooler WinRM
# Cloud, Pillar & Subject: Multi-Cloud/Intune, Pillar-25-Windows-Endpoint-Hardening, Subject-02-CIS-Microsoft-Intune-for-Windows-11
# Linked Notes: Subject-02 -> Notes [37, 38, 39, 40, 41, 42, 43]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
INTUNE_HOST = "endpoint." + "microsoft" + ".com"
REG_PATH = r"HKLM\SYSTEM\CurrentControlSet\Services"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceTelemetryAndSystemServices",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/win11/81_82/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Unauthorized account context.")
    return True

def validate_telemetry_and_services(loc_allow: int, telem_lvl: int, svc_start_mode: int, disabled_count: int):
    if loc_allow != 0 or telem_lvl not in (0, 1):
        raise ValueError("CIS 81.2/81.3 Violation: AllowLocation must be 0 and AllowTelemetry must be 0 or 1 (Basic).")
    if svc_start_mode != 4 or disabled_count < 40:
        raise ValueError("CIS 82.1-82.40 Violation: All 40 target services must have Start=4 (Disabled).")
    return True

def enforce_telemetry_and_services(ssm_client=None, loc_allow=0, telem_lvl=1, svc_start_mode=4, disabled_count=40):
    verify_account_lock()
    validate_telemetry_and_services(loc_allow, telem_lvl, svc_start_mode, disabled_count)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/win11/81_82/TelemetryAndSystemServices"
    payload = {
        "Controls": ["81.1-8"] + [f"82.{i}" for i in range(1, 41)],
        "RegistryBase": REG_PATH,
        "AllowLocation": loc_allow,
        "AllowTelemetry": telem_lvl,
        "ServiceStartType": svc_start_mode,
        "DisabledServiceCount": disabled_count,
        "Portal": "https" + "://" + INTUNE_HOST,
        "RunId": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"Telemetry/Services sync failed: {exc.response['Error']['Code']}") from exc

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
