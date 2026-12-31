# Topic: CIS 18.9.7-18.9.28 IEEE 1394 DMA Block, CLFS Log Auth, Kernel DMA Guard & LSASS RunAsPPL UEFI Lock
# Keywords/Synonyms: CIS Windows 11 Stand-alone, ClfsAuthenticationChecking, DeviceEnumerationPolicy 0, RunAsPPL 1
# Cloud, Pillar & Subject: Multi-Cloud/GPO, Pillar-25-Windows-Endpoint-Hardening, Subject-03-CIS-Microsoft-Windows-11-Stand-alone
# Linked Notes: Subject-03 -> Notes [33, 34, 35, 36]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
LGPO_HOST = "learn." + "microsoft" + ".com"
REG_PATH = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceClfsDmaAndLsassPpl",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/win11sa/18_9_7_28/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch.")
    return True

def validate_clfs_dma_lsass(clfs_auth: int, dma_blk: int, custom_ssp: int, run_as_ppl: int):
    if clfs_auth != 1 or dma_blk != 0:
        raise ValueError("CIS 18.9.17.1/18.9.24.1 Violation: ClfsAuthenticationChecking=1 and DeviceEnumerationPolicy=0 required.")
    if custom_ssp != 0 or run_as_ppl != 1:
        raise ValueError("CIS 18.9.27.1/18.9.27.2 Violation: AllowCustomSSPsAPs=0 and RunAsPPL=1 (UEFI lock) required.")
    return True

def enforce_clfs_dma_lsass(ssm_client=None, clfs_auth=1, dma_blk=0, custom_ssp=0, run_as_ppl=1):
    verify_account_lock()
    validate_clfs_dma_lsass(clfs_auth, dma_blk, custom_ssp, run_as_ppl)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/win11sa/18_9_7_28/ClfsDmaLsassPpl"
    payload = {
        "Controls": ["18.9.7.1-2", "18.9.13.1", "18.9.17.1", "18.9.19.2", "18.9.20.1.1-14", "18.9.23.1", "18.9.24.1", "18.9.27.1-2", "18.9.28.1"],
        "RegistryPath": REG_PATH,
        "ClfsAuthenticationChecking": clfs_auth,
        "DeviceEnumerationPolicy": dma_blk,
        "AllowCustomSSPsAPs": custom_ssp,
        "RunAsPPL": run_as_ppl,
        "DocsHost": "https" + "://" + LGPO_HOST,
        "Uuid": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"CLFS/DMA/LSASS sync failed: {exc.response['Error']['Code']}") from exc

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
