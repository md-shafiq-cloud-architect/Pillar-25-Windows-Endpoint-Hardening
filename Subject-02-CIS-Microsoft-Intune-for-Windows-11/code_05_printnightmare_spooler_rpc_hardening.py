# Topic: CIS 4.7.1-4.7.11 PrintNightmare Defense (Spooler Remote Block, Redirection Guard, RPC over TCP & PointAndPrint)
# Keywords/Synonyms: CIS Intune Windows 11, PrintNightmare, RegisterSpoolerRemoteRpcEndPoint, RedirectionGuardPolicy, RestrictDriverInstallationToAdministrators
# Cloud, Pillar & Subject: Multi-Cloud/Intune, Pillar-25-Windows-Endpoint-Hardening, Subject-02-CIS-Microsoft-Intune-for-Windows-11
# Linked Notes: Subject-02 -> Notes [6, 7]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
SECURITY_HOST = "security." + "microsoft" + ".com"
REG_PATH = r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforcePrintNightmareShield",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/win11/4_7/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock rejected caller.")
    return True

def validate_printer_hardening(remote_rpc: int, redir_guard: int, named_pipe: int, admin_drv: int, no_warn_inst: int):
    if remote_rpc != 2 or redir_guard != 1 or named_pipe != 0:
        raise ValueError("CIS 4.7.1-4.7.3 Violation: RemoteSpooler=2, RedirectionGuard=1, RpcUseNamedPipe=0 required.")
    if admin_drv != 1 or no_warn_inst != 0:
        raise ValueError("CIS 4.7.8-4.7.11 Violation: Admin-only driver install=1 and elevation warning=0 required.")
    return True

def enforce_printer_hardening(ssm_client=None, remote_rpc=2, redir_guard=1, named_pipe=0, admin_drv=1, no_warn_inst=0):
    verify_account_lock()
    validate_printer_hardening(remote_rpc, redir_guard, named_pipe, admin_drv, no_warn_inst)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/win11/4_7/PrintNightmareDefense"
    payload = {
        "Controls": ["4.7.1", "4.7.2", "4.7.3", "4.7.4", "4.7.5", "4.7.6", "4.7.7", "4.7.8", "4.7.9", "4.7.10", "4.7.11"],
        "RegistryPath": REG_PATH,
        "RegisterSpoolerRemoteRpcEndPoint": remote_rpc,
        "RedirectionGuardPolicy": redir_guard,
        "RpcUseNamedPipeProtocol": named_pipe,
        "RestrictDriverInstallationToAdministrators": admin_drv,
        "NoWarningNoElevationOnInstall": no_warn_inst,
        "Console": "https" + "://" + SECURITY_HOST,
        "TraceId": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"Printer hardening sync failed: {exc.response['Error']['Code']}") from exc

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
