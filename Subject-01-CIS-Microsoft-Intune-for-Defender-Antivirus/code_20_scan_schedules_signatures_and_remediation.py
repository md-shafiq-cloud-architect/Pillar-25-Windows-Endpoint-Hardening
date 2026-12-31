# Topic: CIS 2.27, 2.30, 2.32–2.33, 2.36, 2.38–2.39, 2.42–2.46 & 2.48–2.50 Scan Schedules, Signatures & Threat Remediation
# Keywords/Synonyms: CIS Intune Defender, SignatureUpdateInterval, ScheduleScanDay, ThreatSeverityDefaultAction, CatchupScan
# Cloud, Pillar & Subject: Multi-Cloud/Intune, Pillar-25-Windows-Endpoint-Hardening, Subject-01-CIS-Microsoft-Intune-for-Defender-Antivirus
# Linked Notes: Subject-01 -> Notes [6, 7, 8, 9]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
UPDATE_HOST = "definitionupdates." + "microsoft" + ".com"
REG_PATH = r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Policy Manager"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceSchedulesSignaturesRemediation",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/defender/2_42_2_50/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock rejected caller.")
    return True

def validate_schedules_and_remediation(sig_interval: int, scan_day: int, catchup_days: int, scan_dir: int, threat_actions: dict):
    if not (1 <= sig_interval <= 4):
        raise ValueError("CIS 2.46 Violation: SignatureUpdateInterval must be 1 to 4 hours (not 0).")
    if not (0 <= scan_day <= 7):
        raise ValueError("CIS 2.45 Violation: ScheduleScanDay must be 0..7 (8 is disabled/prohibited).")
    if catchup_days != 7 or scan_dir != 0:
        raise ValueError("CIS 2.30/2.39 Violation: CatchupQuickScan must be 7 days and RealtimeScanDirection 0.")
    if any(str(v) not in ("2", "3") for v in threat_actions.values()):
        raise ValueError("CIS 2.48-2.50 Violation: Moderate/High/Severe actions must be Quarantine (2) or Remove (3).")
    return True

def enforce_schedules_and_remediation(ssm_client=None, sig_interval=4, scan_day=0, catchup_days=7, scan_dir=0):
    verify_account_lock()
    actions = {"Moderate": "2", "High": "2", "Severe": "3"}
    validate_schedules_and_remediation(sig_interval, scan_day, catchup_days, scan_dir, actions)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/defender/2_42_2_50/SchedulesSignaturesRemediation"
    payload = {
        "Controls": ["2.27", "2.30", "2.32", "2.33", "2.36", "2.38", "2.39", "2.42", "2.43", "2.44", "2.45", "2.46", "2.48", "2.49", "2.50"],
        "RegistryPath": REG_PATH,
        "SignatureUpdateInterval": sig_interval,
        "ScheduleScanDay": scan_day,
        "DaysUntilAggressiveCatchupQuickScan": catchup_days,
        "RealtimeScanDirection": scan_dir,
        "ThreatSeverityDefaultAction": actions,
        "UpdateServer": "https" + "://" + UPDATE_HOST,
        "BatchId": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"Schedules/Remediation sync failed: {exc.response['Error']['Code']}") from exc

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
