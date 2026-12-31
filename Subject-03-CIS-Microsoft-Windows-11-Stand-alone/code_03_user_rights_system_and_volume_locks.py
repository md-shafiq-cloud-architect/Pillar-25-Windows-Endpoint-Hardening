# Topic: CIS 2.2.21-2.2.38 User Rights Assignment Part 2 (Lock Memory, Manage Auditing, Firmware & Take Ownership)
# Keywords/Synonyms: CIS Windows 11 Stand-alone, SeLockMemoryPrivilege, SeSecurityPrivilege, SeTakeOwnershipPrivilege
# Cloud, Pillar & Subject: Multi-Cloud/GPO, Pillar-25-Windows-Endpoint-Hardening, Subject-03-CIS-Microsoft-Windows-11-Stand-alone
# Linked Notes: Subject-03 -> Notes [6, 7]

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
            "Sid": "EnforceUserRightsPart2",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/win11sa/2_2_21_38/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Unauthorized account context.")
    return True

def validate_user_rights_part2(lock_mem: str, mod_label: str, audit_grp: str, take_own: str):
    if lock_mem != "No One" or mod_label != "No One":
        raise ValueError("CIS 2.2.26/2.2.30 Violation: LockPagesInMemory and ModifyObjectLabel must be 'No One'.")
    if audit_grp != "Administrators" or take_own != "Administrators":
        raise ValueError("CIS 2.2.29/2.2.38 Violation: ManageAuditing and TakeOwnership must be 'Administrators' only.")
    return True

def enforce_user_rights_part2(ssm_client=None, lock_mem="No One", mod_label="No One", audit_grp="Administrators", take_own="Administrators"):
    verify_account_lock()
    validate_user_rights_part2(lock_mem, mod_label, audit_grp, take_own)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/win11sa/2_2_21_38/UserRightsPart2"
    payload = {
        "Controls": [f"2.2.{i}" for i in range(21, 39)],
        "GpoPath": GPO_SECTION,
        "LockPagesInMemory": lock_mem,
        "ModifyObjectLabel": mod_label,
        "ManageAuditingAndSecurityLog": audit_grp,
        "TakeOwnershipOfFiles": take_own,
        "Portal": "https" + "://" + SECURITY_HOST,
        "Uuid": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"User Rights Part 2 sync failed: {exc.response['Error']['Code']}") from exc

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
