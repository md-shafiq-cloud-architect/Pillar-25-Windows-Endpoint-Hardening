# Topic: CIS 18.10.3-18.10.9 Block Unsigned AppX Packages, Voice Above Lock, AutoPlay & Facial Anti-Spoofing
# Keywords/Synonyms: CIS Windows 11 Stand-alone, DisablePerUserUnsignedPackagesByDefault, NoDriveTypeAutoRun 255, EnhancedAntiSpoofing
# Cloud, Pillar & Subject: Multi-Cloud/GPO, Pillar-25-Windows-Endpoint-Hardening, Subject-03-CIS-Microsoft-Windows-11-Stand-alone
# Linked Notes: Subject-03 -> Notes [39, 40]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
LGPO_HOST = "learn." + "microsoft" + ".com"
REG_PATH = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\Appx"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceAppAutoplayAndBiometrics",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/win11sa/18_10_3_9/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account ID lock violation.")
    return True

def validate_app_autoplay_bio(unsigned_blk: int, voice_lock: int, autorun_all: int, anti_spoof: int):
    if unsigned_blk != 1 or voice_lock != 2:
        raise ValueError("CIS 18.10.4.2/18.10.5.1 Violation: DisablePerUserUnsignedPackages=1 and VoiceAboveLock=2 (Force Deny) required.")
    if autorun_all != 255 or anti_spoof != 1:
        raise ValueError("CIS 18.10.8.3/18.10.9.1.1 Violation: NoDriveTypeAutoRun=255 and EnhancedAntiSpoofing=1 required.")
    return True

def enforce_app_autoplay_bio(ssm_client=None, unsigned_blk=1, voice_lock=2, autorun_all=255, anti_spoof=1):
    verify_account_lock()
    validate_app_autoplay_bio(unsigned_blk, voice_lock, autorun_all, anti_spoof)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/win11sa/18_10_3_9/AppAutoplayBiometrics"
    payload = {
        "Controls": ["18.10.3.1-3", "18.10.4.1-3", "18.10.5.1", "18.10.6.1-2", "18.10.8.1-3", "18.10.9.1.1"],
        "RegistryPath": REG_PATH,
        "DisablePerUserUnsignedPackagesByDefault": unsigned_blk,
        "LetAppsActivateWithVoiceAboveLock": voice_lock,
        "NoDriveTypeAutoRun": autorun_all,
        "EnhancedAntiSpoofing": anti_spoof,
        "DocsHost": "https" + "://" + LGPO_HOST,
        "RunId": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"App/AutoPlay/Biometrics sync failed: {exc.response['Error']['Code']}") from exc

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
