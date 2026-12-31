# Topic: CIS 8.1-8.3, 12.1, 15.1-15.2 & 22.1 Silent BitLocker, Camera Block, Config Refresh & Delivery Optimization
# Keywords/Synonyms: CIS Intune Windows 11, RequireDeviceEncryption, AllowCamera, ConfigRefresh Cadence, DODownloadMode
# Cloud, Pillar & Subject: Multi-Cloud/Intune, Pillar-25-Windows-Endpoint-Hardening, Subject-02-CIS-Microsoft-Intune-for-Windows-11
# Linked Notes: Subject-02 -> Notes [25, 26]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
GRAPH_HOST = "graph." + "microsoft" + ".com"
REG_PATH = r"HKLM\SOFTWARE\Microsoft\PolicyManager\current\device\ConfigRefresh"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceSilentBitLockerAndConfigRefresh",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/win11/8_12_15_22/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch.")
    return True

def validate_bitlocker_camera_refresh(req_enc: int, allow_cam: int, cfg_refresh: int, cadence_min: int, do_mode: int):
    if req_enc != 1 or allow_cam != 0:
        raise ValueError("CIS 8.1/12.1 Violation: RequireDeviceEncryption=1 and AllowCamera=0 required.")
    if cfg_refresh != 1 or not (1 <= cadence_min <= 90) or do_mode == 3:
        raise ValueError("CIS 15.1-2/22.1 Violation: ConfigRefresh=1, Cadence<=90m, and DODownloadMode!=3 required.")
    return True

def enforce_bitlocker_camera_refresh(ssm_client=None, req_enc=1, allow_cam=0, cfg_refresh=1, cadence_min=60, do_mode=1):
    verify_account_lock()
    validate_bitlocker_camera_refresh(req_enc, allow_cam, cfg_refresh, cadence_min, do_mode)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/win11/8_12_15_22/BitLockerCameraRefresh"
    payload = {
        "Controls": ["8.1", "8.2", "8.3", "12.1", "15.1", "15.2", "22.1"],
        "RegistryPath": REG_PATH,
        "RequireDeviceEncryption": req_enc,
        "AllowCamera": allow_cam,
        "ConfigRefreshEnabled": cfg_refresh,
        "RefreshCadenceMinutes": cadence_min,
        "DODownloadMode": do_mode,
        "MdmUri": "https" + "://" + GRAPH_HOST,
        "Token": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"BitLocker/Refresh sync failed: {exc.response['Error']['Code']}") from exc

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
