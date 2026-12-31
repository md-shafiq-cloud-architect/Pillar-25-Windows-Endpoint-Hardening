# Topic: CIS 4.10.4-4.10.19 System Hardening (Process Command Line Audit, CredSSP, IEEE 1394 DMA & ELAM)
# Keywords/Synonyms: CIS Intune Windows 11, ProcessCreationIncludeCmdLine_Enabled, AllowEncryptionOracle, DenyDeviceClasses, DriverLoadPolicy
# Cloud, Pillar & Subject: Multi-Cloud/Intune, Pillar-25-Windows-Endpoint-Hardening, Subject-02-CIS-Microsoft-Intune-for-Windows-11
# Linked Notes: Subject-02 -> Notes [7, 8]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
INTUNE_HOST = "endpoint." + "microsoft" + ".com"
REG_PATH = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceSystemDmaAndCredSsp",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/win11/4_10_4_19/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Unauthorized account ID.")
    return True

def validate_system_dma_credssp(cmdline_audit: int, credssp_oracle: int, deny_dma: int, elam_policy: int, cdp_enable: int):
    if cmdline_audit != 1 or credssp_oracle != 0:
        raise ValueError("CIS 4.10.4.1/4.10.5.1 Violation: CmdLine audit=1 and AllowEncryptionOracle=0 required.")
    if deny_dma != 1 or elam_policy != 3 or cdp_enable != 0:
        raise ValueError("CIS 4.10.9/4.10.13/4.10.19 Violation: DenyDeviceClasses=1, ELAM=3, EnableCdp=0 required.")
    return True

def enforce_system_dma_credssp(ssm_client=None, cmdline_audit=1, credssp_oracle=0, deny_dma=1, elam_policy=3, cdp_enable=0):
    verify_account_lock()
    validate_system_dma_credssp(cmdline_audit, credssp_oracle, deny_dma, elam_policy, cdp_enable)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/win11/4_10_4_19/SystemDmaCredSsp"
    payload = {
        "Controls": ["4.10.4.1", "4.10.5.1", "4.10.5.2", "4.10.9.1.1", "4.10.9.1.2", "4.10.9.1.3", "4.10.9.2", "4.10.13.1", "4.10.19.1"],
        "RegistryPath": REG_PATH,
        "ProcessCreationIncludeCmdLine_Enabled": cmdline_audit,
        "AllowEncryptionOracle": credssp_oracle,
        "DenyDeviceClasses": deny_dma,
        "DriverLoadPolicy": elam_policy,
        "EnableCdp": cdp_enable,
        "Portal": "https" + "://" + INTUNE_HOST,
        "RunId": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"System DMA/CredSSP sync failed: {exc.response['Error']['Code']}") from exc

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
