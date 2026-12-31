# Topic: CIS 4.11.7-4.11.8 BitLocker FVE Recovery Policies, XTS-AES Cipher & Credential UI Hardening
# Keywords/Synonyms: CIS Intune Windows 11, BitLocker FVE, OSRecoveryPassword, XTS-AES 256-bit, DisablePasswordReveal
# Cloud, Pillar & Subject: Multi-Cloud/Intune, Pillar-25-Windows-Endpoint-Hardening, Subject-02-CIS-Microsoft-Intune-for-Windows-11
# Linked Notes: Subject-02 -> Notes [13, 14, 15]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
GRAPH_HOST = "graph." + "microsoft" + ".com"
REG_PATH = r"HKLM\SOFTWARE\Policies\Microsoft\FVE"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceBitLockerFveAndCredUi",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/win11/4_11_7_8/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch.")
    return True

def validate_bitlocker_fve(os_rec_key: int, os_rec_pwd: int, rdv_deny_write: int, xts_cipher: int, hide_reveal: int):
    if os_rec_key != 0 or os_rec_pwd != 1 or rdv_deny_write != 1:
        raise ValueError("CIS 4.11.7.2/4.11.7.3 Violation: OSRecoveryKey=0, OSRecoveryPassword=1, RDVDenyWriteAccess=1 required.")
    if xts_cipher not in (6, 7) or hide_reveal != 1:
        raise ValueError("CIS 4.11.7.4-6/4.11.8.1 Violation: XTS-AES (6 or 7) and DisablePasswordReveal=1 required.")
    return True

def enforce_bitlocker_fve_hardening(ssm_client=None, os_rec_key=0, os_rec_pwd=1, rdv_deny_write=1, xts_cipher=7, hide_reveal=1):
    verify_account_lock()
    validate_bitlocker_fve(os_rec_key, os_rec_pwd, rdv_deny_write, xts_cipher, hide_reveal)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/win11/4_11_7_8/BitLockerFveHardening"
    payload = {
        "Controls": ["4.11.7.1.1-8", "4.11.7.2.1-9", "4.11.7.3.1-2", "4.11.7.4", "4.11.7.5", "4.11.7.6", "4.11.8.1-3"],
        "RegistryPath": REG_PATH,
        "OSRecoveryKey": os_rec_key,
        "OSRecoveryPassword": os_rec_pwd,
        "RDVDenyWriteAccess": rdv_deny_write,
        "XtsAesCipher": xts_cipher,
        "DisablePasswordReveal": hide_reveal,
        "GraphUri": "https" + "://" + GRAPH_HOST,
        "Uuid": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"BitLocker FVE sync failed: {exc.response['Error']['Code']}") from exc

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
