# Topic: CIS 2.2.1-2.2.20 User Rights Assignment Part 1 (No-One Token/OS Locks & 5-Layer Guest Deny)
# Keywords/Synonyms: CIS Windows 11 Stand-alone, SeTcbPrivilege, SeCreateTokenPrivilege, SeDenyNetworkLogonRight, Guests
# Cloud, Pillar & Subject: Multi-Cloud/GPO, Pillar-25-Windows-Endpoint-Hardening, Subject-03-CIS-Microsoft-Windows-11-Stand-alone
# Linked Notes: Subject-03 -> Notes [4, 5]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
SECURITY_HOST = "security." + "microsoft" + ".com"
GPO_SECTION = r"Security Settings\Local Policies\User Rights Assignment"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceUserRightsPart1",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/win11sa/2_2_1_20/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account ID lock violation.")
    return True

def validate_user_rights_part1(act_as_os: str, create_tok: str, debug_grp: str, deny_guests: list):
    if act_as_os != "No One" or create_tok != "No One":
        raise ValueError("CIS 2.2.3/2.2.10 Violation: ActAsPartOfOS and CreateTokenObject must be 'No One'.")
    if debug_grp != "Administrators" or "Guests" not in deny_guests or "Everyone" in deny_guests:
        raise ValueError("CIS 2.2.14-2.2.19 Violation: Debug=Administrators only and Guests denied (never Everyone).")
    return True

def enforce_user_rights_part1(ssm_client=None, act_as_os="No One", create_tok="No One", debug_grp="Administrators", deny_guests=None):
    verify_account_lock()
    guests = deny_guests if deny_guests is not None else ["Guests"]
    validate_user_rights_part1(act_as_os, create_tok, debug_grp, guests)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/win11sa/2_2_1_20/UserRightsPart1"
    payload = {
        "Controls": [f"2.2.{i}" for i in range(1, 21)],
        "GpoPath": GPO_SECTION,
        "ActAsPartOfOperatingSystem": act_as_os,
        "CreateTokenObject": create_tok,
        "DebugPrograms": debug_grp,
        "DenyLogonGroups": guests,
        "Portal": "https" + "://" + SECURITY_HOST,
        "TraceId": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"User Rights Part 1 sync failed: {exc.response['Error']['Code']}") from exc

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
