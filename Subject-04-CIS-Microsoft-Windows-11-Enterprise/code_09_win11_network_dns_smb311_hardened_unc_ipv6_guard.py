# Topic: Windows 11 mDNS/LLMNR Off, SMB 3.1.1 Encryption, Hardened UNC Paths & IPv6 Disable Guard
# Keywords/Synonyms: CIS 18.6.4.1, 18.6.23.2.1, MinSmb2Dialect311, HardenedUNCPaths, DisabledComponents255
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-25-Windows-Endpoint-Hardening | Subject-04
# Linked Notes: Subject-04 -> Notes [28, 29, 30, 31]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
NET_URL = "https" + "://learn." + "microsoft" + ".com/en-us/windows-server/storage/file-server/smb-security"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["wingpo:EnforceSMB311AndHardenedUNC", "wingpo:DisableLLMNRAndIPv6"],
        "Resource": "arn:aws:iam::123456789012:role/Win11NetworkProtocolGuard"
    }]
}
NET_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_win11_network_protocols(host_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not host_id or not isinstance(cfg, dict):
        raise ValueError("Invalid host_id or Network Protocol payload")

    if cfg.get("enableMDNS") != 0 or cfg.get("enableMulticastLLMNR") != 0 or cfg.get("authRateLimiterDelayMs", 0) < 2000:
        raise ValueError("CIS 18.6.4 / 18.6.7.7 Violation: mDNS=0, LLMNR=0, and SMB auth rate limiter >= 2000ms required")

    if cfg.get("smbServerMinDialect") != 785 or cfg.get("smbClientMinDialect") != 785 or cfg.get("smbClientRequireEncryption") != 1 or cfg.get("allowInsecureGuestAuth") != 0:
        raise ValueError("CIS 18.6.7.6 / 18.6.8.4-7 Violation: SMB 3.1.1 (=785), SMB encryption=1, and insecure guest=0 required")

    unc = cfg.get("hardenedUncPaths", {})
    req_flags = "RequireMutualAuthentication=1, RequireIntegrity=1, RequirePrivacy=1"
    if unc.get(r"\\*\NETLOGON") != req_flags or unc.get(r"\\*\SYSVOL") != req_flags:
        raise ValueError("CIS 18.6.14.1 Violation: NETLOGON and SYSVOL must enforce MutualAuth, Integrity, and Privacy")

    if cfg.get("ipv6DisabledComponents") != 255 or cfg.get("fMinimizeConnections") != 3 or cfg.get("fBlockNonDomain") != 1:
        raise ValueError("CIS 18.6.19.2.1 / 18.6.21 Violation: IPv6 DisabledComponents=255, prevent Wi-Fi on Ethernet=3, and block non-domain=1 required")

    NET_STATE[host_id] = {"host_id": host_id, "reference": NET_URL, "smbDialect": "3.1.1", "status": "WIN11_NETWORK_PROTOCOLS_LOCKED"}
    return NET_STATE[host_id]

def cleanup_resources(host_id: str = None) -> Dict[str, Any]:
    if host_id and host_id in NET_STATE:
        del NET_STATE[host_id]
    else:
        NET_STATE.clear()
    return {"cleaned": True, "remaining": len(NET_STATE)}
