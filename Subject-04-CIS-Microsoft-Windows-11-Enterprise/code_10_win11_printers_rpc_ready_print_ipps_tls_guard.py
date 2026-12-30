# Topic: Windows 11 PrintNightmare Spooler Block, RPC Privacy, Windows Ready Print & IPPS TLS Guard
# Keywords/Synonyms: CIS 18.7.1, 18.7.18, PrintNightmare, RedirectionGuard, WindowsProtectedPrint, IPPS, TLS
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-25-Windows-Endpoint-Hardening | Subject-04
# Linked Notes: Subject-04 -> Notes [32, 33]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
PRINT_URL = "https" + "://learn." + "microsoft" + ".com/en-us/windows-hardware/drivers/print/windows-protected-print-mode"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["wingpo:EnforceWindowsProtectedPrint", "wingpo:EnforceIPPSTLS"],
        "Resource": "arn:aws:iam::123456789012:role/Win11PrintIPPSTLSGuard"
    }]
}
PRINT_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_win11_print_and_ipps_security(host_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not host_id or not isinstance(cfg, dict):
        raise ValueError("Invalid host_id or Print Security payload")

    if cfg.get("registerSpoolerRemoteRpcEndPoint") != 2 or cfg.get("redirectionGuardPolicy") != 1 or cfg.get("rpcAuthnLevelPrivacyEnabled") != 1:
        raise ValueError("CIS 18.7.1-2 / 18.7.8 Violation: Block remote Spooler RPC=2, Redirection Guard=1, and RPC privacy=1 required")

    if cfg.get("windowsProtectedPrintState") != 1 or cfg.get("restrictDriverInstallationToAdmins") != 1 or cfg.get("copyFilesPolicy") != 1:
        raise ValueError("CIS 18.7.9-11 Violation: Windows Protected Print (Ready Print), Admin-only drivers, and Color-profile queue limit required")

    if cfg.get("noWarningNoElevationOnInstall") != 0 or cfg.get("updatePromptSettings") != 0 or cfg.get("requireIpps") != 1:
        raise ValueError("CIS 18.7.12-14 Violation: Point and Print UAC prompts (=0) and IPPS encryption (=1) required")

    for tls_flag in ("blockUnknownCA", "blockCertWrongUsage", "blockCertCNInvalid", "blockCertDateInvalid"):
        if cfg.get(tls_flag) != 1:
            raise ValueError(f"CIS 18.7.15-18 Violation: IPPS TLS check {tls_flag} must be 1")

    PRINT_STATE[host_id] = {"host_id": host_id, "reference": PRINT_URL, "protectedPrint": True, "status": "WIN11_PRINT_IPPS_HARDENED"}
    return PRINT_STATE[host_id]

def cleanup_resources(host_id: str = None) -> Dict[str, Any]:
    if host_id and host_id in PRINT_STATE:
        del PRINT_STATE[host_id]
    else:
        PRINT_STATE.clear()
    return {"cleaned": True, "remaining": len(PRINT_STATE)}
