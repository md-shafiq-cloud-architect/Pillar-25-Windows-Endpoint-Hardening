# Topic: CIS 50.1, 54.1 & 55.1-55.7 LSA Protected Process (UEFI Lock), App Store Lock & Block AlwaysInstallElevated
# Keywords/Synonyms: CIS Intune Windows 11, RunAsPPL, BlockNonAdminUserInstall, AlwaysInstallElevated, EnableUserControl
# Cloud, Pillar & Subject: Multi-Cloud/Intune, Pillar-25-Windows-Endpoint-Hardening, Subject-02-CIS-Microsoft-Intune-for-Windows-11
# Linked Notes: Subject-02 -> Notes [35]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
SECURITY_HOST = "security." + "microsoft" + ".com"
REG_PATH = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceLsaPplStoreAndMsi",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/win11/50_54_55/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account ID lock violation.")
    return True

def validate_lsa_store_msi(run_as_ppl: int, msg_sync: int, block_non_admin: int, msi_user_ctrl: int, msi_elevated: int):
    if run_as_ppl != 1 or msg_sync != 0 or block_non_admin != 1:
        raise ValueError("CIS 50.1/54.1/55.4 Violation: RunAsPPL=1 (UEFI lock), AllowMessageSync=0, BlockNonAdminInstall=1 required.")
    if msi_user_ctrl != 0 or msi_elevated != 0:
        raise ValueError("CIS 55.6/55.7 Violation: MSI EnableUserControl=0 and AlwaysInstallElevated=0 required.")
    return True

def enforce_lsa_store_msi(ssm_client=None, run_as_ppl=1, msg_sync=0, block_non_admin=1, msi_user_ctrl=0, msi_elevated=0):
    verify_account_lock()
    validate_lsa_store_msi(run_as_ppl, msg_sync, block_non_admin, msi_user_ctrl, msi_elevated)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/win11/50_54_55/LsaStoreMsiHardening"
    payload = {
        "Controls": ["50.1", "54.1", "55.1", "55.2", "55.3", "55.4", "55.5", "55.6", "55.7"],
        "RegistryPath": REG_PATH,
        "RunAsPPL": run_as_ppl,
        "AllowMessageSync": msg_sync,
        "BlockNonAdminUserInstall": block_non_admin,
        "EnableUserControl": msi_user_ctrl,
        "AlwaysInstallElevated": msi_elevated,
        "Console": "https" + "://" + SECURITY_HOST,
        "Nonce": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"LSA/Store/MSI sync failed: {exc.response['Error']['Code']}") from exc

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
