# Topic: CIS 2.21 & 2.22 ASR Block WMI Event Subscription Persistence and PSExec/WMI Lateral Movement
# Keywords/Synonyms: CIS Intune Defender, ASR WMI Persistence, PSExec WMI Process Creation, Lateral Movement
# Cloud, Pillar & Subject: Multi-Cloud/Intune, Pillar-25-Windows-Endpoint-Hardening, Subject-01-CIS-Microsoft-Intune-for-Defender-Antivirus
# Linked Notes: Subject-01 -> Notes [5, 6]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
GRAPH_HOST = "graph." + "microsoft" + ".com"
WMI_PERSIST_GUID = "e6db77e5-3df2-4cf1-b95a-636979351e5b"
PSEXEC_WMI_GUID = "d1e49aac-8f56-4280-b9ba-993a6d77406c"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceAsrLateralMovementGuard",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/defender/2_21_2_22/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Unauthorized caller account.")
    return True

def validate_asr_wmi_psexec(wmi_persist_mode: int, psexec_mode: int):
    if wmi_persist_mode != 1:
        raise ValueError("CIS 2.21 Violation: WMI persistence ASR must be Block (1).")
    if psexec_mode not in (1, 2):
        raise ValueError("CIS 2.22 Violation: PSExec/WMI lateral movement ASR must be Block (1) or Audit (2).")
    return True

def enforce_asr_wmi_psexec_guard(ssm_client=None, wmi_persist_mode=1, psexec_mode=2):
    verify_account_lock()
    validate_asr_wmi_psexec(wmi_persist_mode, psexec_mode)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/defender/2_21_2_22/AsrWmiPsexec"
    payload = {
        "Controls": ["2.21", "2.22"],
        "ASPRules": f"{WMI_PERSIST_GUID}={wmi_persist_mode}|{PSEXEC_WMI_GUID}={psexec_mode}",
        "GraphRef": "https" + "://" + GRAPH_HOST,
        "TraceId": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"ASR WMI/PSExec sync failed: {exc.response['Error']['Code']}") from exc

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
