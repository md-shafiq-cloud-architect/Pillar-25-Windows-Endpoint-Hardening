# Topic: CIS 18.10.10.1-18.10.10.2 BitLocker Fixed & OS Drives (Smart Cards, Enhanced PIN, Secure Boot & 48-Digit Key)
# Keywords/Synonyms: CIS Windows 11 Stand-alone, FDVEnforceUserCert, UseEnhancedPin, OSAllowSecureBootForIntegrity, OSRecoveryPassword
# Cloud, Pillar & Subject: Multi-Cloud/GPO, Pillar-25-Windows-Endpoint-Hardening, Subject-03-CIS-Microsoft-Windows-11-Stand-alone
# Linked Notes: Subject-03 -> Notes [40, 41, 42]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
SECURITY_HOST = "security." + "microsoft" + ".com"
REG_PATH = r"HKLM\SOFTWARE\Policies\Microsoft\FVE"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceBitLockerFixedAndOsGpo",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/win11sa/18_10_10_1_2/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Unauthorized account context.")
    return True

def validate_bitlocker_fixed_os(fdv_hw: int, fdv_cert: int, enh_pin: int, os_sb: int, os_rec_pwd: int, os_rec_key: int):
    if fdv_hw != 0 or fdv_cert != 1 or enh_pin != 1:
        raise ValueError("CIS 18.10.10.1.7/10/2.1 Violation: FDVHardwareEncryption=0, FDVEnforceUserCert=1, UseEnhancedPin=1 required.")
    if os_sb != 1 or os_rec_pwd != 1 or os_rec_key != 0:
        raise ValueError("CIS 18.10.10.2.2/5/6 Violation: OS SecureBoot=1, OSRecoveryPassword=1, OSRecoveryKey=0 required.")
    return True

def enforce_bitlocker_fixed_os(ssm_client=None, fdv_hw=0, fdv_cert=1, enh_pin=1, os_sb=1, os_rec_pwd=1, os_rec_key=0):
    verify_account_lock()
    validate_bitlocker_fixed_os(fdv_hw, fdv_cert, enh_pin, os_sb, os_rec_pwd, os_rec_key)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/win11sa/18_10_10_1_2/BitLockerFixedAndOs"
    payload = {
        "Controls": [f"18.10.10.1.{i}" for i in range(1, 11)] + [f"18.10.10.2.{i}" for i in range(1, 9)],
        "RegistryPath": REG_PATH,
        "FDVHardwareEncryption": fdv_hw,
        "FDVEnforceUserCert": fdv_cert,
        "UseEnhancedPin": enh_pin,
        "OSAllowSecureBootForIntegrity": os_sb,
        "OSRecoveryPassword": os_rec_pwd,
        "OSRecoveryKey": os_rec_key,
        "Portal": "https" + "://" + SECURITY_HOST,
        "Uuid": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"BitLocker Fixed/OS sync failed: {exc.response['Error']['Code']}") from exc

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
