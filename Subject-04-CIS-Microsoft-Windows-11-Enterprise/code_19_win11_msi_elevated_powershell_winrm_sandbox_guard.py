# Topic: Windows 11 AlwaysInstallElevated Off, PowerShell Logging, WinRM Lock & Windows Sandbox Guard
# Keywords/Synonyms: CIS 18.10.82.2, 18.10.92.3, AlwaysInstallElevated0, EnableScriptBlockLogging, WindowsSandbox
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-25-Windows-Endpoint-Hardening | Subject-04
# Linked Notes: Subject-04 -> Notes [61, 62]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
PS_URL = "https" + "://learn." + "microsoft" + ".com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["wingpo:EnforcePowerShellLogging", "wingpo:IsolateWindowsSandboxAndWinRM"],
        "Resource": "arn:aws:iam::123456789012:role/Win11PowerShellSandboxGuard"
    }]
}
PS_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_win11_powershell_winrm_and_sandbox(host_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not host_id or not isinstance(cfg, dict):
        raise ValueError("Invalid host_id or PowerShell/WinRM/Sandbox payload")

    if cfg.get("alwaysInstallElevated") != 0 or cfg.get("enableMPR") != 0 or cfg.get("disableAutomaticRestartSignOn") != 1:
        raise ValueError("CIS 18.10.82-83 Violation: AlwaysInstallElevated=0, MPR password=0, and AutoRestartSignOn disabled=1 required")

    if cfg.get("enableScriptBlockLogging") != 1 or cfg.get("enableTranscripting") != 1:
        raise ValueError("CIS 18.10.88.1-2 Violation: PowerShell Script Block Logging=1 and Transcription=1 required")

    if cfg.get("winrmClientAllowBasic") != 0 or cfg.get("winrmClientAllowUnencrypted") != 0 or cfg.get("winrmServiceAllowBasic") != 0 or cfg.get("winrmServiceAllowAutoConfig") != 0 or cfg.get("winrmDisableRunAs") != 1:
        raise ValueError("CIS 18.10.90 Violation: WinRM Basic=0, Unencrypted=0, AutoConfig=0, and DisableRunAs=1 required")

    if cfg.get("sandboxAllowClipboard") != 0 or cfg.get("sandboxAllowMappedFolders") != 0 or cfg.get("sandboxAllowNetworking") != 0:
        raise ValueError("CIS 18.10.92.1-3 Violation: Windows Sandbox clipboard, folder mapping, and networking must all be disabled (=0)")

    PS_STATE[host_id] = {"host_id": host_id, "reference": PS_URL, "psLogging": True, "status": "WIN11_POWERSHELL_SANDBOX_LOCKED"}
    return PS_STATE[host_id]

def cleanup_resources(host_id: str = None) -> Dict[str, Any]:
    if host_id and host_id in PS_STATE:
        del PS_STATE[host_id]
    else:
        PS_STATE.clear()
    return {"cleaned": True, "remaining": len(PS_STATE)}
