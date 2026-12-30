# Topic: Windows 11 VBS, HVCI UEFI Lock, Credential Guard, Secure Launch & Kernel Shadow Stacks Guard
# Keywords/Synonyms: CIS 18.9.3.1, 18.9.5.7, VirtualizationBasedSecurity, HVCI, CredentialGuard, KernelShadowStacks
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-25-Windows-Endpoint-Hardening | Subject-04
# Linked Notes: Subject-04 -> Notes [34, 35]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
VBS_URL = "https" + "://learn." + "microsoft" + ".com/en-us/windows/security/hardware-security/enable-virtualization-based-protection-of-code-integrity"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["wingpo:EnforceVBSAndCredentialGuard", "wingpo:EnforceKernelShadowStacks"],
        "Resource": "arn:aws:iam::123456789012:role/Win11DeviceGuardVBSGuard"
    }]
}
VBS_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_win11_vbs_and_credential_guard(host_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not host_id or not isinstance(cfg, dict):
        raise ValueError("Invalid host_id or Device Guard payload")

    if cfg.get("processCreationIncludeCmdLine") != 1 or cfg.get("allowEncryptionOracle") != 0 or cfg.get("allowProtectedCreds") != 1:
        raise ValueError("CIS 18.9.3-4 Violation: Cmdline audit=1, CredSSP Force Updated Clients=0, and Remote Credential Guard=1 required")

    if cfg.get("enableVBS") != 1 or cfg.get("platformSecurityFeatures") not in (1, 3) or cfg.get("hvciUefiLock") != 1 or cfg.get("hvciMatRequired") != 1:
        raise ValueError("CIS 18.9.5.1-4 Violation: VBS=1, Secure Boot/DMA (1 or 3), HVCI UEFI lock=1, and MAT=1 required")

    if cfg.get("credentialGuardUefiLock") != 1 or cfg.get("secureLaunchEnabled") != 1 or cfg.get("kernelShadowStacksLaunch") != 1:
        raise ValueError("CIS 18.9.5.5-7 Violation: Credential Guard UEFI lock=1, Secure Launch=1, and Kernel Shadow Stacks=1 required")

    VBS_STATE[host_id] = {"host_id": host_id, "reference": VBS_URL, "credentialGuard": "UEFI_LOCK", "status": "WIN11_VBS_DEVICE_GUARD_LOCKED"}
    return VBS_STATE[host_id]

def cleanup_resources(host_id: str = None) -> Dict[str, Any]:
    if host_id and host_id in VBS_STATE:
        del VBS_STATE[host_id]
    else:
        VBS_STATE.clear()
    return {"cleaned": True, "remaining": len(VBS_STATE)}
