# Topic: CIS 18.10.36-18.10.50 Location Off, Block MSA Auth, Defender Application Guard Managed Mode & OneDrive Block
# Keywords/Synonyms: CIS Windows 11 Stand-alone, AllowAppHVSI_ProviderSet 1, DisableUserAuth 1, DisableFileSyncNGSC 1
# Cloud, Pillar & Subject: Multi-Cloud/GPO, Pillar-25-Windows-Endpoint-Hardening, Subject-03-CIS-Microsoft-Windows-11-Stand-alone
# Linked Notes: Subject-03 -> Notes [48, 49]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
SECURITY_HOST = "security." + "microsoft" + ".com"
REG_PATH = r"HKLM\SOFTWARE\Policies\Microsoft\AppHVSI"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceApplicationGuardAndOneDrive",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/win11sa/18_10_36_50/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account ID lock violation.")
    return True

def validate_appguard_onedrive(msa_blk: int, ag_mode: int, ag_cam: int, ag_save: int, onedrive_dis: int):
    if msa_blk != 1 or ag_mode != 1:
        raise ValueError("CIS 18.10.41.1/18.10.43.6 Violation: DisableUserAuth=1 and ApplicationGuard ManagedMode=1 required.")
    if ag_cam != 0 or ag_save != 0 or onedrive_dis != 1:
        raise ValueError("CIS 18.10.43.2/4/50.1 Violation: AppGuard Cam/Save=0 and OneDrive DisableFileSyncNGSC=1 required.")
    return True

def enforce_appguard_onedrive(ssm_client=None, msa_blk=1, ag_mode=1, ag_cam=0, ag_save=0, onedrive_dis=1):
    verify_account_lock()
    validate_appguard_onedrive(msa_blk, ag_mode, ag_cam, ag_save, onedrive_dis)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/win11sa/18_10_36_50/AppGuardAndOneDrive"
    payload = {
        "Controls": ["18.10.36.1", "18.10.40.1", "18.10.41.1", "18.10.43.1", "18.10.43.2", "18.10.43.3", "18.10.43.4", "18.10.43.5", "18.10.43.6", "18.10.49.1", "18.10.50.1"],
        "RegistryPath": REG_PATH,
        "DisableUserAuth": msa_blk,
        "AllowAppHVSI_ProviderSet": ag_mode,
        "AllowCameraMicrophoneRedirection": ag_cam,
        "SaveFilesToHost": ag_save,
        "DisableFileSyncNGSC": onedrive_dis,
        "Portal": "https" + "://" + SECURITY_HOST,
        "Uuid": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"AppGuard/OneDrive sync failed: {exc.response['Error']['Code']}") from exc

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
