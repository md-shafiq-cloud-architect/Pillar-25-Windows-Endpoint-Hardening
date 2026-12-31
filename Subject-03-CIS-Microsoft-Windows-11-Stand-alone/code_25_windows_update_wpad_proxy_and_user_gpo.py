# Topic: CIS 18.10.94, 18.11 & 19 Windows Update, Disable WPAD/Loopback Proxy & User Configuration HKU Policies
# Keywords/Synonyms: CIS Windows 11 Stand-alone, DisableWpad 1, DisableProxyAuthenticationSchemes 256, SaveZoneInformation 2, NoInplaceSharing 1
# Cloud, Pillar & Subject: Multi-Cloud/GPO, Pillar-25-Windows-Endpoint-Hardening, Subject-03-CIS-Microsoft-Windows-11-Stand-alone
# Linked Notes: Subject-03 -> Notes [58, 59, 60, 61]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
LGPO_HOST = "learn." + "microsoft" + ".com"
REG_PATH = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceUpdateWpadAndUserGpo",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/win11sa/18_11_19/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Unauthorized account ID.")
    return True

def validate_update_wpad_user_gpo(pause_blk: int, wpad_dis: int, proxy_auth: int, save_zone: int, no_share: int):
    if pause_blk != 1 or wpad_dis != 1 or proxy_auth not in (256, 287):
        raise ValueError("CIS 18.10.94.2.4/18.11.1-2 Violation: PauseUpdatesBlock=1, DisableWpad=1, ProxyAuthSchemes in (256,287) required.")
    if save_zone != 2 or no_share != 1:
        raise ValueError("CIS 19.7.5.1/19.7.26.1 Violation: User SaveZoneInformation=2 and NoInplaceSharing=1 required.")
    return True

def enforce_update_wpad_user_gpo(ssm_client=None, pause_blk=1, wpad_dis=1, proxy_auth=256, save_zone=2, no_share=1):
    verify_account_lock()
    validate_update_wpad_user_gpo(pause_blk, wpad_dis, proxy_auth, save_zone, no_share)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/win11sa/18_11_19/UpdateWpadAndUserGpo"
    payload = {
        "Controls": ["18.10.94.1-4", "18.11.1", "18.11.2", "19.5.1.1", "19.6.6.1.1", "19.7.5.1-2", "19.7.8.1-5", "19.7.26.1", "19.7.46.2.1"],
        "RegistryPath": REG_PATH,
        "SetDisablePauseUXAccess": pause_blk,
        "DisableWpad": wpad_dis,
        "DisableProxyAuthenticationSchemes": proxy_auth,
        "UserSaveZoneInformation": save_zone,
        "UserNoInplaceSharing": no_share,
        "DocsHost": "https" + "://" + LGPO_HOST,
        "Uuid": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"Update/WPAD/UserGPO sync failed: {exc.response['Error']['Code']}") from exc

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
