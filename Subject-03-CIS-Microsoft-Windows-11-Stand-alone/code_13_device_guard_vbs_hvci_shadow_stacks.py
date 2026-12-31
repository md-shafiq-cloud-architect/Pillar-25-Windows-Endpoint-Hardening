# Topic: CIS 18.9.3-18.9.5 Device Guard (VBS, HVCI UEFI Lock, Credential Guard & Kernel Shadow Stacks)
# Keywords/Synonyms: CIS Windows 11 Stand-alone, HypervisorEnforcedCodeIntegrity, LsaCfgFlags 1, ConfigureKernelShadowStacksLaunch
# Cloud, Pillar & Subject: Multi-Cloud/GPO, Pillar-25-Windows-Endpoint-Hardening, Subject-03-CIS-Microsoft-Windows-11-Stand-alone
# Linked Notes: Subject-03 -> Notes [31, 32, 33]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
SECURITY_HOST = "security." + "microsoft" + ".com"
REG_PATH = r"HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceDeviceGuardHardware",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/win11sa/18_9_5/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Unauthorized account context.")
    return True

def validate_device_guard_hw(vbs_on: int, hvci_uefi: int, cred_uefi: int, shadow_stk: int):
    if vbs_on != 1 or hvci_uefi != 1:
        raise ValueError("CIS 18.9.5.1/18.9.5.3 Violation: VBS=1 and HVCI=1 (UEFI lock) required.")
    if cred_uefi != 1 or shadow_stk != 1:
        raise ValueError("CIS 18.9.5.5/18.9.5.7 Violation: CredentialGuard=1 (UEFI lock) and KernelShadowStacks=1 required.")
    return True

def enforce_device_guard_hw(ssm_client=None, vbs_on=1, hvci_uefi=1, cred_uefi=1, shadow_stk=1):
    verify_account_lock()
    validate_device_guard_hw(vbs_on, hvci_uefi, cred_uefi, shadow_stk)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/win11sa/18_9_5/DeviceGuardHardware"
    payload = {
        "Controls": ["18.9.3.1", "18.9.4.1", "18.9.4.2", "18.9.5.1", "18.9.5.2", "18.9.5.3", "18.9.5.4", "18.9.5.5", "18.9.5.6", "18.9.5.7"],
        "RegistryPath": REG_PATH,
        "EnableVirtualizationBasedSecurity": vbs_on,
        "HypervisorEnforcedCodeIntegrity": hvci_uefi,
        "LsaCfgFlags": cred_uefi,
        "ConfigureKernelShadowStacksLaunch": shadow_stk,
        "Portal": "https" + "://" + SECURITY_HOST,
        "RunId": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"Device Guard HW sync failed: {exc.response['Error']['Code']}") from exc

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
