# Topic: CIS 91-102 HVCI (UEFI Lock), Wi-Fi Sense/Widgets Block, Windows Hello Biometrics & Windows Sandbox Isolation
# Keywords/Synonyms: CIS Intune Windows 11, HypervisorEnforcedCodeIntegrity, MinimumPINLength 6, RequireSecurityDevice, Windows Sandbox
# Cloud, Pillar & Subject: Multi-Cloud/Intune, Pillar-25-Windows-Endpoint-Hardening, Subject-02-CIS-Microsoft-Intune-for-Windows-11
# Linked Notes: Subject-02 -> Notes [47, 48]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
SECURITY_HOST = "security." + "microsoft" + ".com"
REG_PATH = r"HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceHvciHelloAndSandbox",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/win11/91_102/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Unauthorized account ID.")
    return True

def validate_hvci_hello_sandbox(hvci_uefi: int, pin_len: int, req_tpm: bool, sb_clip: int, sb_net: int):
    if hvci_uefi != 1 or pin_len < 6 or not req_tpm:
        raise ValueError("CIS 91.1/98.3-4 Violation: HVCI=1 (UEFI lock), PIN>=6, and TPM Required=True.")
    if sb_clip != 0 or sb_net != 0:
        raise ValueError("CIS 102.1/102.2 Violation: Windows Sandbox Clipboard and Networking must be 0 (Not allowed).")
    return True

def enforce_hvci_hello_sandbox(ssm_client=None, hvci_uefi=1, pin_len=6, req_tpm=True, sb_clip=0, sb_net=0):
    verify_account_lock()
    validate_hvci_hello_sandbox(hvci_uefi, pin_len, req_tpm, sb_clip, sb_net)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/win11/91_102/HvciHelloSandbox"
    payload = {
        "Controls": ["91.1", "91.2", "94.1", "95.1", "98.1", "98.2", "98.3", "98.4", "99.1", "99.2", "102.1", "102.2"],
        "RegistryPath": REG_PATH,
        "HypervisorEnforcedCodeIntegrity": hvci_uefi,
        "MinimumPINLength": pin_len,
        "RequireSecurityDevice": req_tpm,
        "SandboxAllowClipboard": sb_clip,
        "SandboxAllowNetworking": sb_net,
        "Console": "https" + "://" + SECURITY_HOST,
        "Uuid": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"HVCI/Hello/Sandbox sync failed: {exc.response['Error']['Code']}") from exc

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
