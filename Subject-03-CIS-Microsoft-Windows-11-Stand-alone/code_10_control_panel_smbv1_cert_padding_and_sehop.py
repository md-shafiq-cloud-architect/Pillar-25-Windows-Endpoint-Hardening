# Topic: CIS 18.1-18.4 Lock Screen Camera/Slideshow Block, Disable SMBv1, Enable Certificate Padding, SEHOP & WDigest
# Keywords/Synonyms: CIS Windows 11 Stand-alone, NoLockScreenCamera, mrxsmb10 Start 4, EnableCertPaddingCheck, SEHOP, WDigest
# Cloud, Pillar & Subject: Multi-Cloud/GPO, Pillar-25-Windows-Endpoint-Hardening, Subject-03-CIS-Microsoft-Windows-11-Stand-alone
# Linked Notes: Subject-03 -> Notes [23, 24]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
SECURITY_HOST = "security." + "microsoft" + ".com"
REG_PATH = r"HKLM\SOFTWARE\Microsoft\Cryptography\Wintrust\Config"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceControlPanelAndSecGuide",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/win11sa/18_1_4/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account ID lock violation.")
    return True

def validate_cp_and_secguide(no_cam: int, smb1_drv: int, cert_pad: int, sehop_dis: int, wdigest: int):
    if no_cam != 1 or smb1_drv != 4:
        raise ValueError("CIS 18.1.1.1/18.4.1 Violation: NoLockScreenCamera=1 and mrxsmb10 Start=4 required.")
    if cert_pad != 1 or sehop_dis != 0 or wdigest != 0:
        raise ValueError("CIS 18.4.3-18.4.6 Violation: EnableCertPaddingCheck=1, SEHOP=0, WDigest UseLogonCredential=0 required.")
    return True

def enforce_cp_and_secguide(ssm_client=None, no_cam=1, smb1_drv=4, cert_pad=1, sehop_dis=0, wdigest=0):
    verify_account_lock()
    validate_cp_and_secguide(no_cam, smb1_drv, cert_pad, sehop_dis, wdigest)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/win11sa/18_1_4/ControlPanelAndSecGuide"
    payload = {
        "Controls": ["18.1.1.1", "18.1.1.2", "18.1.2.2", "18.1.3", "18.4.1", "18.4.2", "18.4.3", "18.4.4", "18.4.5", "18.4.6"],
        "RegistryPath": REG_PATH,
        "NoLockScreenCamera": no_cam,
        "Mrxsmb10Start": smb1_drv,
        "EnableCertPaddingCheck": cert_pad,
        "DisableExceptionChainValidation": sehop_dis,
        "UseLogonCredential": wdigest,
        "Portal": "https" + "://" + SECURITY_HOST,
        "RunId": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"ControlPanel/SecGuide sync failed: {exc.response['Error']['Code']}") from exc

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
