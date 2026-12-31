# Topic: CIS 1.1, 1.2 & 4.1.3 Lock Screen Hardening (Cortana, Toasts, Camera & Slideshow)
# Keywords/Synonyms: CIS Intune Windows 11, Above Lock, AllowCortanaAboveLock, AllowToasts, NoLockScreenCamera
# Cloud, Pillar & Subject: Multi-Cloud/Intune, Pillar-25-Windows-Endpoint-Hardening, Subject-02-CIS-Microsoft-Intune-for-Windows-11
# Linked Notes: Subject-02 -> Notes [2, 10]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
GRAPH_HOST = "graph." + "microsoft" + ".com"
REG_PATH = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\Personalization"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceLockScreenHardening",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/win11/1_1_4_1_3/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Unauthorized account context.")
    return True

def validate_lockscreen_controls(cortana_lock: int, toasts_lock: int, no_cam: int, no_slide: int):
    if cortana_lock != 0 or toasts_lock != 0:
        raise ValueError("CIS 1.1/1.2 Violation: AllowCortanaAboveLock and AllowToasts must be 0 (Block).")
    if no_cam != 1 or no_slide != 1:
        raise ValueError("CIS 4.1.3.1/4.1.3.2 Violation: NoLockScreenCamera and NoLockScreenSlideshow must be 1.")
    return True

def enforce_lockscreen_hardening(ssm_client=None, cortana_lock=0, toasts_lock=0, no_cam=1, no_slide=1):
    verify_account_lock()
    validate_lockscreen_controls(cortana_lock, toasts_lock, no_cam, no_slide)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/win11/1_1_4_1_3/LockScreenHardening"
    payload = {
        "Controls": ["1.1", "1.2", "4.1.3.1", "4.1.3.2"],
        "RegistryPath": REG_PATH,
        "AllowCortanaAboveLock": cortana_lock,
        "AllowToasts": toasts_lock,
        "NoLockScreenCamera": no_cam,
        "NoLockScreenSlideshow": no_slide,
        "MdmUri": "https" + "://" + GRAPH_HOST + "/v1.0/deviceManagement",
        "RunId": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"Lock screen sync failed: {exc.response['Error']['Code']}") from exc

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
