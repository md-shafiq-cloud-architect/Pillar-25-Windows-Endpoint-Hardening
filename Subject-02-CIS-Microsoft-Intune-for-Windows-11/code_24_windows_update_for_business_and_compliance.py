# Topic: CIS 104-106 Windows Update For Business, Wireless Display PIN & Device Compliance Health Checks
# Keywords/Synonyms: CIS Intune Windows 11, DeferFeatureUpdatesPeriodInDays 180, RequirePinForPairing, Device Compliance BitLocker TPM
# Cloud, Pillar & Subject: Multi-Cloud/Intune, Pillar-25-Windows-Endpoint-Hardening, Subject-02-CIS-Microsoft-Intune-for-Windows-11
# Linked Notes: Subject-02 -> Notes [49, 50]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
MDM_HOST = "manage." + "microsoft" + ".com"
REG_PATH = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceUpdateAndDeviceCompliance",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/win11/104_106/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock rejected caller.")
    return True

def validate_update_and_compliance(defer_days: int, preview_bld: int, pause_blk: int, compliance_checks: dict):
    if defer_days < 180 or preview_bld != 0 or pause_blk != 1:
        raise ValueError("CIS 104.2-104.5 Violation: DeferFeatureUpdates>=180d, DisablePreviewBuilds=0, BlockPauseUpdates=1 required.")
    required_keys = ["BitLocker", "SecureBoot", "CodeIntegrity", "Firewall", "TPM", "Antivirus", "Antispyware"]
    if not all(compliance_checks.get(k) == "Require" for k in required_keys):
        raise ValueError("CIS 106.1-106.2 Violation: All 7 Device Compliance checks must be set to 'Require'.")
    return True

def enforce_update_and_compliance(ssm_client=None, defer_days=180, preview_bld=0, pause_blk=1):
    verify_account_lock()
    checks = {k: "Require" for k in ["BitLocker", "SecureBoot", "CodeIntegrity", "Firewall", "TPM", "Antivirus", "Antispyware"]}
    validate_update_and_compliance(defer_days, preview_bld, pause_blk, checks)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/win11/104_106/UpdateAndCompliance"
    payload = {
        "Controls": ["104.1", "104.2", "104.3", "104.4", "104.5", "105.1", "106.1.1-3", "106.2.1.1-4"],
        "RegistryPath": REG_PATH,
        "DeferFeatureUpdatesPeriodInDays": defer_days,
        "ManagePreviewBuilds": preview_bld,
        "SetDisablePauseUXAccess": pause_blk,
        "CompliancePolicy": checks,
        "MdmUri": "https" + "://" + MDM_HOST,
        "RunId": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"Update/Compliance sync failed: {exc.response['Error']['Code']}") from exc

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
