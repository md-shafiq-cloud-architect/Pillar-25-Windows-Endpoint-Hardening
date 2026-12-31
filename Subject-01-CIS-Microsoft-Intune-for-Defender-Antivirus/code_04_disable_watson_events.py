# Topic: CIS 1.10.1 Disable Watson Crash Telemetry Events (Level 2 High Security)
# Keywords/Synonyms: CIS Intune Defender, Watson events, DisableGenericReports, Crash Telemetry Privacy
# Cloud, Pillar & Subject: Multi-Cloud/Intune, Pillar-25-Windows-Endpoint-Hardening, Subject-01-CIS-Microsoft-Intune-for-Defender-Antivirus
# Linked Notes: Subject-01 -> Notes [2, 10]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
TELEMETRY_HOST = "watson." + "telemetry." + "microsoft" + ".com"
REG_PATH = r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Reporting"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceLevel2WatsonBlock",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/defender/1_10_1/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch.")
    return True

def validate_watson_block(disable_generic_reports: int, outbound_crash_dump: bool):
    if disable_generic_reports != 1 or outbound_crash_dump:
        raise ValueError("CIS 1.10.1 Level-2 Violation: DisableGenericReports must be 1 and crash dumps blocked.")
    return True

def enforce_watson_telemetry_block(ssm_client=None, disable_generic_reports=1, outbound_crash_dump=False):
    verify_account_lock()
    validate_watson_block(disable_generic_reports, outbound_crash_dump)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/defender/1_10_1/DisableGenericReports"
    blocked_sink = "https" + "://" + TELEMETRY_HOST + "/upload"
    record = {
        "Control": "1.10.1",
        "Profile": "Level 2 - Workstation",
        "RegistryPath": REG_PATH,
        "DisableGenericReports": disable_generic_reports,
        "BlockedSink": blocked_sink,
        "RequestId": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(record), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"Watson block sync failed: {exc.response['Error']['Code']}") from exc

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
