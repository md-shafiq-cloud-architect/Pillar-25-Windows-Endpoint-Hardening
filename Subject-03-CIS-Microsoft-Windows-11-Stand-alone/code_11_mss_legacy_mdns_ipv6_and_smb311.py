# Topic: CIS 18.5-18.6 MSS Legacy, Disable mDNS & IPv6, SMB 3.1.1, Hardened UNC Paths & Wi-Fi Sense Block
# Keywords/Synonyms: CIS Windows 11 Stand-alone, EnableMDNS 0, DisabledComponents 255, MinSmb2Dialect 785, HardenedPaths
# Cloud, Pillar & Subject: Multi-Cloud/GPO, Pillar-25-Windows-Endpoint-Hardening, Subject-03-CIS-Microsoft-Windows-11-Stand-alone
# Linked Notes: Subject-03 -> Notes [24, 25, 26, 27, 28, 29]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
LGPO_HOST = "learn." + "microsoft" + ".com"
REG_PATH = r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceMssAndNetworkTemplates",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/win11sa/18_5_6/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Unauthorized caller account.")
    return True

def validate_mss_and_network_gpo(mdns_on: int, ipv6_dis: int, min_smb: int, wifi_sense: int, safe_dll: int):
    if mdns_on != 0 or ipv6_dis != 255 or safe_dll != 1:
        raise ValueError("CIS 18.5.9/18.6.4.1/18.6.19.2.1 Violation: SafeDllSearchMode=1, EnableMDNS=0, IPv6 DisabledComponents=255 required.")
    if min_smb != 785 or wifi_sense != 0:
        raise ValueError("CIS 18.6.7.6/18.6.23.2.1 Violation: MinSmb2Dialect=785 (3.1.1) and AutoConnectAllowedOEM=0 required.")
    return True

def enforce_mss_and_network_gpo(ssm_client=None, mdns_on=0, ipv6_dis=255, min_smb=785, wifi_sense=0, safe_dll=1):
    verify_account_lock()
    validate_mss_and_network_gpo(mdns_on, ipv6_dis, min_smb, wifi_sense, safe_dll)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/win11sa/18_5_6/MssAndNetworkTemplates"
    payload = {
        "Controls": ["18.5.1-12", "18.6.4.1-2", "18.6.5.1", "18.6.7.1-7", "18.6.8.1-7", "18.6.9-14", "18.6.19.2.1", "18.6.20-23"],
        "RegistryPath": REG_PATH,
        "EnableMDNS": mdns_on,
        "DisabledComponentsIPv6": ipv6_dis,
        "MinSmb2Dialect": min_smb,
        "AutoConnectAllowedOEM": wifi_sense,
        "SafeDllSearchMode": safe_dll,
        "DocsHost": "https" + "://" + LGPO_HOST,
        "RunId": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"MSS/Network GPO sync failed: {exc.response['Error']['Code']}") from exc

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
