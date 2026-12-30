# Topic: Windows 11 IEEE 1394 DMA Block, ELAM Driver Policy, CLFS Log Auth & GPO Refresh Guard
# Keywords/Synonyms: CIS 18.9.7.1.1, 18.9.19.5, DenyDeviceClasses, EarlyLaunchAntimalware, ClfsAuthenticationChecking
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-25-Windows-Endpoint-Hardening | Subject-04
# Linked Notes: Subject-04 -> Notes [35, 36]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
ELAM_URL = "https" + "://learn." + "microsoft" + ".com/en-us/windows-hardware/drivers/install/early-launch-antimalware"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["wingpo:BlockIEEE1394DMA", "wingpo:EnforceELAMAndGPORefresh"],
        "Resource": "arn:aws:iam::123456789012:role/Win11DMAELAMGuard"
    }]
}
ELAM_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_win11_dma_elam_and_gpo(host_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not host_id or not isinstance(cfg, dict):
        raise ValueError("Invalid host_id or DMA/ELAM payload")

    ieee_guids = {
        "{d48179be-ec20-11d1-b6b8-00c04fa372a7}",
        "{7ebefbc0-3200-11d2-b4c2-00a0C9697d07}",
        "{c06ff265-ae09-48f0-812c-16753d7cba83}",
        "{6bdd1fc1-810f-11d0-bec7-08002be2092f}",
    }
    if cfg.get("denyDeviceClasses") != 1 or not ieee_guids.issubset(set(cfg.get("deniedDeviceGuids", []))) or cfg.get("denyDeviceClassesRetroactive") != 1:
        raise ValueError("CIS 18.9.7.1 Violation: IEEE 1394 device setup classes must be blocked retroactively")

    if cfg.get("preventDeviceMetadataFromNetwork") != 1 or cfg.get("elamDriverLoadPolicy") != 3 or cfg.get("clfsAuthChecking") != 1:
        raise ValueError("CIS 18.9.7.2 / 18.9.13 / 18.9.17 Violation: Metadata network=1, ELAM policy=3, and CLFS auth=1 required")

    if cfg.get("noBackgroundPolicy") != 0 or cfg.get("noGPOListChanges") != 0 or cfg.get("enableCdp") != 0 or cfg.get("disableBkGndGroupPolicyPresent") is not False:
        raise ValueError("CIS 18.9.19.2-5 Violation: Periodic GPO processing even if unchanged and CDP=0 required")

    ELAM_STATE[host_id] = {"host_id": host_id, "reference": ELAM_URL, "elamPolicy": 3, "status": "WIN11_DMA_ELAM_GPO_HARDENED"}
    return ELAM_STATE[host_id]

def cleanup_resources(host_id: str = None) -> Dict[str, Any]:
    if host_id and host_id in ELAM_STATE:
        del ELAM_STATE[host_id]
    else:
        ELAM_STATE.clear()
    return {"cleaned": True, "remaining": len(ELAM_STATE)}
