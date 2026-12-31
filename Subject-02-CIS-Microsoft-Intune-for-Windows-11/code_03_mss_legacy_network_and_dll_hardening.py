# Topic: CIS 4.5.1-4.5.12 MSS Legacy Hardening (AutoAdminLogon, IP Source Routing, SafeDllSearchMode, Event Warning)
# Keywords/Synonyms: CIS Intune Windows 11, AutoAdminLogon, DisableIPSourceRouting, SafeDllSearchMode, WarningLevel
# Cloud, Pillar & Subject: Multi-Cloud/Intune, Pillar-25-Windows-Endpoint-Hardening, Subject-02-CIS-Microsoft-Intune-for-Windows-11
# Linked Notes: Subject-02 -> Notes [3, 4]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
MDM_HOST = "manage." + "microsoft" + ".com"
REG_PATH = r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceMssLegacyHardening",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/win11/4_5/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch.")
    return True

def validate_mss_controls(auto_logon: int, ip_src_route: int, safe_dll: int, tcp_retrans: int, warn_pct: int):
    if auto_logon != 0 or ip_src_route != 2 or safe_dll != 1:
        raise ValueError("CIS 4.5.1-4.5.9 Violation: AutoAdminLogon=0, IPSourceRouting=2, SafeDllSearchMode=1 required.")
    if tcp_retrans != 3 or not (1 <= warn_pct <= 90):
        raise ValueError("CIS 4.5.10-4.5.12 Violation: TcpMaxDataRetransmissions=3 and WarningLevel<=90 required.")
    return True

def enforce_mss_legacy_hardening(ssm_client=None, auto_logon=0, ip_src_route=2, safe_dll=1, tcp_retrans=3, warn_pct=90):
    verify_account_lock()
    validate_mss_controls(auto_logon, ip_src_route, safe_dll, tcp_retrans, warn_pct)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/win11/4_5/MssLegacyHardening"
    payload = {
        "Controls": ["4.5.1", "4.5.2", "4.5.3", "4.5.4", "4.5.5", "4.5.6", "4.5.7", "4.5.8", "4.5.9", "4.5.10", "4.5.11", "4.5.12"],
        "RegistryPath": REG_PATH,
        "AutoAdminLogon": auto_logon,
        "DisableIPSourceRouting": ip_src_route,
        "SafeDllSearchMode": safe_dll,
        "TcpMaxDataRetransmissions": tcp_retrans,
        "SecurityLogWarningLevel": warn_pct,
        "MdmUri": "https" + "://" + MDM_HOST,
        "EventId": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"MSS Legacy sync failed: {exc.response['Error']['Code']}") from exc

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
