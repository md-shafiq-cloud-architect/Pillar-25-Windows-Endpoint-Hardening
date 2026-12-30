# Topic: Windows 11 NTLMv2 Only, Kerberos AES, LDAP Sealing & UAC Admin Approval Mode Guard
# Keywords/Synonyms: CIS 2.3.10.1, 2.3.17.8, LmCompatibilityLevel5, SupportedEncryptionTypes, EnableLUA, PromptOnSecureDesktop
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-25-Windows-Endpoint-Hardening | Subject-04
# Linked Notes: Subject-04 -> Notes [11, 12, 13, 14]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
UAC_URL = "https" + "://learn." + "microsoft" + ".com/en-us/windows/security/identity-protection/user-account-control/user-account-control-group-policy-and-registry-key-settings"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["wingpo:EnforceNTLMv2AndKerberosAES", "wingpo:EnforceUACSecureDesktop"],
        "Resource": "arn:aws:iam::123456789012:role/Win11CryptoUACGuard"
    }]
}
UAC_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_win11_network_crypto_and_uac(host_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not host_id or not isinstance(cfg, dict):
        raise ValueError("Invalid host_id or Crypto/UAC payload")

    if cfg.get("restrictAnonymousSAM") != 1 or cfg.get("restrictAnonymous") != 1 or cfg.get("nullSessionPipes") != [] or cfg.get("nullSessionShares") != []:
        raise ValueError("CIS 2.3.10.2-11 Violation: Anonymous SAM/shares enumeration and null session pipes/shares must be blocked")

    if cfg.get("lmCompatibilityLevel") != 5 or cfg.get("kerberosEncryptionTypes") != 2147483640 or cfg.get("ntlmMinClientSec") != 537395200 or cfg.get("ntlmMinServerSec") != 537395200:
        raise ValueError("CIS 2.3.11.4-10 Violation: NTLMv2 only (=5), Kerberos AES-only (=2147483640), and 128-bit NTLM SSP required")

    if cfg.get("enableLUA") != 1 or cfg.get("filterAdministratorToken") != 1 or cfg.get("consentPromptBehaviorUser") != 0 or cfg.get("promptOnSecureDesktop") != 1:
        raise ValueError("CIS 2.3.17.1-8 Violation: Full UAC Admin Approval Mode, auto-deny standard users, and Secure Desktop required")

    UAC_STATE[host_id] = {"host_id": host_id, "reference": UAC_URL, "lmLevel": 5, "status": "WIN11_CRYPTO_UAC_HARDENED"}
    return UAC_STATE[host_id]

def cleanup_resources(host_id: str = None) -> Dict[str, Any]:
    if host_id and host_id in UAC_STATE:
        del UAC_STATE[host_id]
    else:
        UAC_STATE.clear()
    return {"cleaned": True, "remaining": len(UAC_STATE)}
