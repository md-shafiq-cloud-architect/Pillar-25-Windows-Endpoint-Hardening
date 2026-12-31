# Topic: CIS 4.11.36-4.11.55 Store Block, Disable ARSO, PowerShell ScriptBlock/Transcription & WinRM Lock
# Keywords/Synonyms: CIS Intune Windows 11, DisableAutomaticRestartSignOn, EnableScriptBlockLogging, WinRM AllowBasic
# Cloud, Pillar & Subject: Multi-Cloud/Intune, Pillar-25-Windows-Endpoint-Hardening, Subject-02-CIS-Microsoft-Intune-for-Windows-11
# Linked Notes: Subject-02 -> Notes [20, 21, 22]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
INTUNE_HOST = "endpoint." + "microsoft" + ".com"
REG_PATH = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforcePowerShellAndWinRmLock",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/win11/4_11_53_55/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Unauthorized account context.")
    return True

def validate_ps_and_winrm(arso_dis: int, ps_block: int, ps_trans: int, winrm_basic: int, winrm_unenc: int, remote_shell: int):
    if arso_dis != 1 or ps_block != 1 or ps_trans != 1:
        raise ValueError("CIS 4.11.49.2/4.11.53 Violation: ARSO=1, ScriptBlockLogging=1, Transcription=1 required.")
    if winrm_basic != 0 or winrm_unenc != 0 or remote_shell != 0:
        raise ValueError("CIS 4.11.54/4.11.55 Violation: WinRM Basic=0, Unencrypted=0, AllowRemoteShellAccess=0 required.")
    return True

def enforce_ps_and_winrm_lock(ssm_client=None, arso_dis=1, ps_block=1, ps_trans=1, winrm_basic=0, winrm_unenc=0, remote_shell=0):
    verify_account_lock()
    validate_ps_and_winrm(arso_dis, ps_block, ps_trans, winrm_basic, winrm_unenc, remote_shell)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/win11/4_11_53_55/PowerShellAndWinRm"
    payload = {
        "Controls": ["4.11.36.1", "4.11.41.1-2", "4.11.48.1", "4.11.49.1-2", "4.11.51.2.1", "4.11.53.1-2", "4.11.54.1.1-3", "4.11.54.2.1-4", "4.11.55.1"],
        "RegistryPath": REG_PATH,
        "DisableAutomaticRestartSignOn": arso_dis,
        "EnableScriptBlockLogging": ps_block,
        "EnableTranscripting": ps_trans,
        "WinRmAllowBasic": winrm_basic,
        "WinRmAllowUnencryptedTraffic": winrm_unenc,
        "AllowRemoteShellAccess": remote_shell,
        "Portal": "https" + "://" + INTUNE_HOST,
        "TraceId": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"PowerShell/WinRM sync failed: {exc.response['Error']['Code']}") from exc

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
