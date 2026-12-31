# Topic: CIS 1.3.1 Lock Local Setting Override for Microsoft MAPS Reporting
# Keywords/Synonyms: CIS Intune Defender, MAPS local override, SpynetReporting, MDM policy lock
# Cloud, Pillar & Subject: Multi-Cloud/Intune, Pillar-25-Windows-Endpoint-Hardening, Subject-01-CIS-Microsoft-Intune-for-Defender-Antivirus
# Linked Notes: Subject-01 -> Notes [1]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
GRAPH_HOST = "graph." + "microsoft" + ".com"
REG_PATH = r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Spynet"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceMapsOverrideAuditOnly",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/defender/1_3_1/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    identity = client.get_caller_identity()
    if identity.get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Unauthorized account context detected.")
    return True

def validate_maps_override_policy(local_override_dword: int, provider_uri: str):
    if GRAPH_HOST not in provider_uri:
        raise ValueError("Untrusted MDM endpoint rejected.")
    if local_override_dword != 0:
        raise ValueError("CIS 1.3.1 Violation: LocalSettingOverrideSpynetReporting must be 0.")
    return True

def enforce_maps_local_override_lock(ssm_client=None, local_override_dword=0, client_token=None):
    verify_account_lock()
    token = client_token or str(uuid.uuid4())
    endpoint = "https" + "://" + GRAPH_HOST + "/v1.0/deviceManagement/configurationPolicies"
    validate_maps_override_policy(local_override_dword, endpoint)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/defender/1_3_1/LocalSettingOverrideSpynetReporting"
    payload = {
        "Benchmark": "CIS-Intune-Defender-v1.0.1",
        "Control": "1.3.1",
        "RegistryPath": REG_PATH,
        "Value": local_override_dword,
        "IdempotencyToken": token
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        resp = client.get_parameter(Name=param_name)
        return json.loads(resp["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"Intune state sync failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None):
    client = ssm_client or boto3.client("ssm")
    while CREATED_RESOURCES:
        res_type, res_id = CREATED_RESOURCES.pop()
        if res_type == "ssm_param":
            try:
                client.delete_parameter(Name=res_id)
            except ClientError:
                pass
    return True
