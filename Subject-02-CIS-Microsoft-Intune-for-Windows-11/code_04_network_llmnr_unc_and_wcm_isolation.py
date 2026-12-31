# Topic: CIS 4.6.4-4.6.18 Network Hardening (Disable LLMNR, LLTD, Bridge/ICS, Hardened UNC Paths & WCM)
# Keywords/Synonyms: CIS Intune Windows 11, EnableMulticast, Hardened UNC Paths, NETLOGON SYSVOL, fMinimizeConnections
# Cloud, Pillar & Subject: Multi-Cloud/Intune, Pillar-25-Windows-Endpoint-Hardening, Subject-02-CIS-Microsoft-Intune-for-Windows-11
# Linked Notes: Subject-02 -> Notes [4, 5, 6]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
GRAPH_HOST = "graph." + "microsoft" + ".com"
REG_PATH = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceNetworkIsolationAndUnc",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/win11/4_6/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Unauthorized caller account.")
    return True

def validate_network_isolation(llmnr_mcast: int, bridge_allow: int, ics_allow: int, min_conn: int, block_nondom: int, unc_hardened: bool):
    if llmnr_mcast != 0 or bridge_allow != 0 or ics_allow != 0:
        raise ValueError("CIS 4.6.4.1/4.6.9 Violation: LLMNR, Network Bridge & ICS must be 0.")
    if min_conn != 3 or block_nondom != 1 or not unc_hardened:
        raise ValueError("CIS 4.6.11.1/4.6.18 Violation: Hardened UNC paths and WCM isolation (3 & 1) required.")
    return True

def enforce_network_isolation(ssm_client=None, llmnr_mcast=0, bridge_allow=0, ics_allow=0, min_conn=3, block_nondom=1, unc_hardened=True):
    verify_account_lock()
    validate_network_isolation(llmnr_mcast, bridge_allow, ics_allow, min_conn, block_nondom, unc_hardened)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/win11/4_6/NetworkAndUncHardening"
    payload = {
        "Controls": ["4.6.4.1", "4.6.8.1", "4.6.8.2", "4.6.9.1", "4.6.9.2", "4.6.9.3", "4.6.11.1", "4.6.17.1", "4.6.17.2", "4.6.18.1", "4.6.18.2"],
        "RegistryPath": REG_PATH,
        "EnableMulticast": llmnr_mcast,
        "fMinimizeConnections": min_conn,
        "fBlockNonDomain": block_nondom,
        "UncPolicy": "RequireMutualAuthentication=1,RequireIntegrity=1,RequirePrivacy=1",
        "ApiHost": "https" + "://" + GRAPH_HOST,
        "Nonce": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"Network isolation sync failed: {exc.response['Error']['Code']}") from exc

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
