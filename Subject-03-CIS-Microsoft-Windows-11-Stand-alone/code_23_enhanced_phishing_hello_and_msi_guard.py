# Topic: CIS 18.10.77-18.10.82 Enhanced Phishing Protection, GameDVR Block, Windows Hello ESS & MSI Installer Lock
# Keywords/Synonyms: CIS Windows 11 Stand-alone, CaptureThreatWindow, NotifyPasswordReuse, AllowGameDVR 0, AlwaysInstallElevated 0
# Cloud, Pillar & Subject: Multi-Cloud/GPO, Pillar-25-Windows-Endpoint-Hardening, Subject-03-CIS-Microsoft-Windows-11-Stand-alone
# Linked Notes: Subject-03 -> Notes [54, 55]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
SMARTSCREEN_HOST = "smartscreen." + "microsoft" + ".com"
REG_PATH = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WTDS\Components"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforcePhishingHelloAndMsi",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/win11sa/18_10_77_82/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Unauthorized caller account.")
    return True

def validate_phishing_hello_msi(phish_all: int, game_dvr: int, ess_on: int, msi_elev: int):
    if phish_all != 1 or game_dvr != 0:
        raise ValueError("CIS 18.10.77.1/18.10.79.1 Violation: Enhanced Phishing=1 and AllowGameDVR=0 required.")
    if ess_on != 1 or msi_elev != 0:
        raise ValueError("CIS 18.10.80.1/18.10.82.2 Violation: EnableESSWithSupportedPeripherals=1 and AlwaysInstallElevated=0 required.")
    return True

def enforce_phishing_hello_msi(ssm_client=None, phish_all=1, game_dvr=0, ess_on=1, msi_elev=0):
    verify_account_lock()
    validate_phishing_hello_msi(phish_all, game_dvr, ess_on, msi_elev)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/win11sa/18_10_77_82/PhishingHelloMsi"
    payload = {
        "Controls": ["18.10.77.1.1-5", "18.10.77.2.1", "18.10.79.1", "18.10.80.1", "18.10.81.1-2", "18.10.82.1-3"],
        "RegistryPath": REG_PATH,
        "EnhancedPhishingProtection": phish_all,
        "AllowGameDVR": game_dvr,
        "EnableESSWithSupportedPeripherals": ess_on,
        "AlwaysInstallElevated": msi_elev,
        "SmartScreenUri": "https" + "://" + SMARTSCREEN_HOST,
        "TraceId": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"Phishing/Hello/MSI sync failed: {exc.response['Error']['Code']}") from exc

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
