# Topic: CIS 18.10.10.3-18.10.17 BitLocker Removable Drives, Camera Block, Credential UI & Diagnostic Data
# Keywords/Synonyms: CIS Windows 11 Stand-alone, RDVDenyWriteAccess, AllowCamera 0, DisablePasswordReveal, AllowTelemetry
# Cloud, Pillar & Subject: Multi-Cloud/GPO, Pillar-25-Windows-Endpoint-Hardening, Subject-03-CIS-Microsoft-Windows-11-Stand-alone
# Linked Notes: Subject-03 -> Notes [42, 43, 44, 45]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
LGPO_HOST = "learn." + "microsoft" + ".com"
REG_PATH = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceRdvCameraAndTelemetry",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/win11sa/18_10_10_17/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch.")
    return True

def validate_rdv_camera_telemetry(rdv_deny: int, allow_cam: int, hide_reveal: int, telem_lvl: int, do_mode: int):
    if rdv_deny != 1 or allow_cam != 0 or hide_reveal != 1:
        raise ValueError("CIS 18.10.10.3.11/18.10.11.1/18.10.15.1 Violation: RDVDenyWriteAccess=1, AllowCamera=0, DisablePasswordReveal=1 required.")
    if telem_lvl not in (0, 1) or do_mode == 3:
        raise ValueError("CIS 18.10.16.1/18.10.17.1 Violation: AllowTelemetry in (0,1) and DODownloadMode!=3 required.")
    return True

def enforce_rdv_camera_telemetry(ssm_client=None, rdv_deny=1, allow_cam=0, hide_reveal=1, telem_lvl=1, do_mode=1):
    verify_account_lock()
    validate_rdv_camera_telemetry(rdv_deny, allow_cam, hide_reveal, telem_lvl, do_mode)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/win11sa/18_10_10_17/RdvCameraTelemetry"
    payload = {
        "Controls": [f"18.10.10.3.{i}" for i in range(2, 13)] + ["18.10.11.1", "18.10.13.1-3", "18.10.14.1", "18.10.15.1-3", "18.10.16.1-6", "18.10.17.1"],
        "RegistryPath": REG_PATH,
        "RDVDenyWriteAccess": rdv_deny,
        "AllowCamera": allow_cam,
        "DisablePasswordReveal": hide_reveal,
        "AllowTelemetry": telem_lvl,
        "DODownloadMode": do_mode,
        "DocsHost": "https" + "://" + LGPO_HOST,
        "RunId": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"RDV/Camera/Telemetry sync failed: {exc.response['Error']['Code']}") from exc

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
