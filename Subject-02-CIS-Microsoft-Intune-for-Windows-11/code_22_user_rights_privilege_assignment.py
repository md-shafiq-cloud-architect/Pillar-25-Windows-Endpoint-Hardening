# Topic: CIS 90.1-90.35 User Rights Assignment Hardening (SID Restrictions, Deny Guests/Local & No-One Locks)
# Keywords/Synonyms: CIS Intune Windows 11, User Rights SID, S-1-5-32-544, Deny Access From Network, Act As Part Of OS
# Cloud, Pillar & Subject: Multi-Cloud/Intune, Pillar-25-Windows-Endpoint-Hardening, Subject-02-CIS-Microsoft-Intune-for-Windows-11
# Linked Notes: Subject-02 -> Notes [43, 44, 45, 46, 47]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
GRAPH_HOST = "graph." + "microsoft" + ".com"
ADMIN_SID = "*S-1-5-32-544"
GUEST_SID = "*S-1-5-32-546"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceUserRightsSidAssignment",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/win11/90/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch.")
    return True

def validate_user_rights(act_as_os: str, create_tok: str, debug_sid: str, deny_net_sids: list):
    if act_as_os != "No One" or create_tok != "No One":
        raise ValueError("CIS 90.3/90.11 Violation: ActAsPartOfOS and CreateToken must be 'No One'.")
    if debug_sid != ADMIN_SID or GUEST_SID not in deny_net_sids:
        raise ValueError("CIS 90.12/90.13 Violation: DebugPrograms must be Administrators only and Guests denied network logon.")
    return True

def enforce_user_rights_hardening(ssm_client=None, act_as_os="No One", create_tok="No One", debug_sid=ADMIN_SID, deny_net_sids=None):
    verify_account_lock()
    deny_list = deny_net_sids if deny_net_sids is not None else [GUEST_SID, "*S-1-5-113"]
    validate_user_rights(act_as_os, create_tok, debug_sid, deny_list)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/win11/90/UserRightsAssignments"
    payload = {
        "Controls": [f"90.{i}" for i in range(1, 36)],
        "ActAsPartOfTheOperatingSystem": act_as_os,
        "CreateToken": create_tok,
        "DebugPrograms": debug_sid,
        "DenyAccessFromNetwork": deny_list,
        "GraphUri": "https" + "://" + GRAPH_HOST,
        "Token": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"User Rights sync failed: {exc.response['Error']['Code']}") from exc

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
