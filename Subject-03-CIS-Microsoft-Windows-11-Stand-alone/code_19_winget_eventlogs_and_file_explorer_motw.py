# Topic: CIS 18.10.18-18.10.29 Desktop App Installer (winget) Lock, Event Log Sizing & File Explorer DEP/MotW
# Keywords/Synonyms: CIS Windows 11 Stand-alone, EnableAppInstaller 0, Security MaxSize 196608, DisableMotWOnInsecurePathCopy 0
# Cloud, Pillar & Subject: Multi-Cloud/GPO, Pillar-25-Windows-Endpoint-Hardening, Subject-03-CIS-Microsoft-Windows-11-Stand-alone
# Linked Notes: Subject-03 -> Notes [46, 47, 48]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
SECURITY_HOST = "security." + "microsoft" + ".com"
REG_PATH = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\AppInstaller"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceWingetLogsAndExplorer",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/win11sa/18_10_18_29/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Unauthorized account ID.")
    return True

def validate_winget_logs_explorer(app_inst: int, sec_kb: int, dep_off: int, motw_off: int):
    if app_inst != 0 or sec_kb < 196608:
        raise ValueError("CIS 18.10.18.1/18.10.26.2.2 Violation: EnableAppInstaller=0 and Security Log>=196608KB required.")
    if dep_off != 0 or motw_off != 0:
        raise ValueError("CIS 18.10.29.3/18.10.29.4 Violation: NoDataExecutionPrevention=0 and DisableMotW=0 required.")
    return True

def enforce_winget_logs_explorer(ssm_client=None, app_inst=0, sec_kb=196608, dep_off=0, motw_off=0):
    verify_account_lock()
    validate_winget_logs_explorer(app_inst, sec_kb, dep_off, motw_off)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/win11sa/18_10_18_29/WingetLogsExplorer"
    payload = {
        "Controls": [f"18.10.18.{i}" for i in range(1, 8)] + ["18.10.26.1-4"] + [f"18.10.29.{i}" for i in range(2, 7)],
        "RegistryPath": REG_PATH,
        "EnableAppInstaller": app_inst,
        "SecurityMaxSizeKB": sec_kb,
        "NoDataExecutionPrevention": dep_off,
        "DisableMotWOnInsecurePathCopy": motw_off,
        "Portal": "https" + "://" + SECURITY_HOST,
        "Token": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"Winget/Logs/Explorer sync failed: {exc.response['Error']['Code']}") from exc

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
