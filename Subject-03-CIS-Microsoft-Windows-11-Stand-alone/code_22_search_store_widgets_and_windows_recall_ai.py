# Topic: CIS 18.10.58-18.10.73 Search/Cortana Block, Store Lock, Widgets Off & Disable Windows Recall AI
# Keywords/Synonyms: CIS Windows 11 Stand-alone, AllowRecallEnablement 0, RemoveWindowsStore 1, AllowNewsAndInterests 0
# Cloud, Pillar & Subject: Multi-Cloud/GPO, Pillar-25-Windows-Endpoint-Hardening, Subject-03-CIS-Microsoft-Windows-11-Stand-alone
# Linked Notes: Subject-03 -> Notes [52, 53, 54]

import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
SECURITY_HOST = "security." + "microsoft" + ".com"
REG_PATH = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsAI"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceSearchStoreAndRecallBlock",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/cis/win11sa/18_10_58_73/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account ID lock violation.")
    return True

def validate_search_store_recall(enc_idx: int, store_off: int, widgets_on: int, recall_on: int):
    if enc_idx != 0 or store_off != 1:
        raise ValueError("CIS 18.10.59.5/18.10.66.4 Violation: EncryptedFileIndexing=0 and RemoveWindowsStore=1 required.")
    if widgets_on != 0 or recall_on != 0:
        raise ValueError("CIS 18.10.72.1/18.10.73.1 Violation: AllowNewsAndInterests=0 and AllowRecallEnablement=0 required.")
    return True

def enforce_search_store_recall(ssm_client=None, enc_idx=0, store_off=1, widgets_on=0, recall_on=0):
    verify_account_lock()
    validate_search_store_recall(enc_idx, store_off, widgets_on, recall_on)
    client = ssm_client or boto3.client("ssm")
    param_name = "/cis/win11sa/18_10_58_73/SearchStoreAndRecall"
    payload = {
        "Controls": ["18.10.58.1", "18.10.59.2-7", "18.10.63.1", "18.10.66.1-4", "18.10.72.1", "18.10.73.1"],
        "RegistryPath": REG_PATH,
        "AllowIndexingEncryptedStoresOrItems": enc_idx,
        "RemoveWindowsStore": store_off,
        "AllowNewsAndInterests": widgets_on,
        "AllowRecallEnablement": recall_on,
        "Portal": "https" + "://" + SECURITY_HOST,
        "Uuid": str(uuid.uuid4())
    }
    try:
        client.put_parameter(Name=param_name, Value=json.dumps(payload), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm_param", param_name))
        return json.loads(client.get_parameter(Name=param_name)["Parameter"]["Value"])
    except ClientError as exc:
        raise RuntimeError(f"Search/Store/Recall sync failed: {exc.response['Error']['Code']}") from exc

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
