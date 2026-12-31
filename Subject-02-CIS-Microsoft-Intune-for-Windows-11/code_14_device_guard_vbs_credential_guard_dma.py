# Topic: CIS 23.1-23.4, 27.1 & 33.1-33.5 Device Guard (VBS, Credential Guard UEFI Lock), DMA Guard & Experience Lock
# Keywords/Synonyms: CIS Intune Windows 11, LsaCfgFlags, EnableVirtualizationBasedSecurity, DeviceEnumerationPolicy, AllowCortana
# Cloud, Pillar & Subject: Multi-Cloud/Intune, Pillar-25-Windows-Endpoint-Hardening, Subject-02-CIS-Microsoft-Intune-for-Windows-11
# Linked Notes: Subject-02 -> Notes [26, 27]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
MDM_HOST = "manage." + "microsoft" + ".com"
REG_PATH = r"HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceDeviceGuardAndDmaLock",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/win11/23_27_33/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Unauthorized caller account.")
    return True

def validate_device_guard_dma(cred_guard: int, vbs_on: int, plat_sec: int, dma_enum: int, cortana: int):
    if cred_guard != 1 or vbs_on != 1 or plat_sec not in (1, 3):
        raise ValueError("CIS 23.2-23.4 Violation: CredentialGuard=1 (UEFI lock), VBS=1, PlatformSecurity in (1,3) required.")
    if dma_enum != 0 or cortana != 0:
        raise ValueError("CIS 27.1/33.1 Violation: DeviceEnumerationPolicy=0 (Block all) and AllowCortana=0 required.")
    return True

def enforce_device_guard_dma(ssm_client=None, cred_guard=1, vbs_on=1, plat_sec=3, dma_enum=0, cortana=0):
    verify_account_lock()
    validate_device_guard_dma(cred_guard, vbs_on, plat_sec, dma_enum, cortana)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/win11/23_27_33/DeviceGuardAndDma"
    payload = {
        "Controls": ["23.1", "23.2", "23.3", "23.4", "27.1", "33.1", "33.2", "33.3", "33.4", "33.5"],
        "RegistryPath": REG_PATH,
        "LsaCfgFlags": cred_guard,
        "EnableVirtualizationBasedSecurity": vbs_on,
        "RequirePlatformSecurityFeatures": plat_sec,
        "DeviceEnumerationPolicy": dma_enum,
        "AllowCortana": cortana,
        "MdmPortal": "https" + "://" + MDM_HOST,
        "Uuid": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"Device Guard/DMA sync failed: {exc.response['Error']['Code']}") from exc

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
