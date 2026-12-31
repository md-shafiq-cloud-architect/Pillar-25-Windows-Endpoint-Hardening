# Subject-02: CIS Microsoft Intune for Windows 11 Benchmark (v5.0.1)

## Part I: Compact Architect X-Ray (Security Design & Trade-Offs)

### 01. `code_01_above_lock_and_lockscreen_hardening.py` (CIS 1.1, 1.2 & 4.1.3 | Notes [2, 10])
Blocks Cortana voice queries, toast notifications, camera activation, and photo slideshows above the lock screen; trade-off is no quick lock-screen camera or notifications. Async Q&A: (1) Registry for lock camera: NoLockScreenCamera=1. (2) Autopilot scope: Assign to user groups.

### 02. `code_02_smbv1_sehop_wdigest_guard.py` (CIS 4.4.1–4.4.5 | Notes [3])
Enforces UAC network token filtering, disables SMBv1 client/server, enables SEHOP, and disables plaintext WDigest credential caching in LSASS; trade-off is legacy SMBv1 devices lose file access. Async Q&A: (1) mrxsmb10 Start value: 4. (2) WDigest registry: UseLogonCredential=0.

### 03. `code_03_mss_legacy_network_and_dll_hardening.py` (CIS 4.5.1–4.5.12 | Notes [3, 4])
Blocks AutoAdminLogon, disables IPv4/IPv6 source routing and ICMP redirects, enforces SafeDllSearchMode, sets 3 TCP retransmissions, and alerts at 90% security log capacity; trade-off is slower dial-up/VPN reconnects without saved credentials. Async Q&A: (1) SafeDllSearchMode value: 1. (2) Security log warning threshold: 90%.

### 04. `code_04_network_llmnr_unc_and_wcm_isolation.py` (CIS 4.6.4–4.6.18 | Notes [4, 5, 6])
Disables LLMNR multicast poisoning, LLTD topology discovery, Network Bridge, ICS, and simultaneous Wi-Fi/Ethernet connections while hardening NETLOGON/SYSVOL UNC paths; trade-off is pure Entra-joined devices without on-prem AD may need UNC exceptions. Async Q&A: (1) WCM fMinimizeConnections value: 3. (2) LLMNR registry: EnableMulticast=0.

### 05. `code_05_printnightmare_spooler_rpc_hardening.py` (CIS 4.7.1–4.7.11 | Notes [6, 7])
Mitigates PrintNightmare by blocking remote Spooler client connections, enabling Redirection Guard, enforcing RPC over TCP, restricting driver installs to admins, and requiring UAC elevation prompts; trade-off is standard users cannot install shared print drivers. Async Q&A: (1) Remote Spooler value: 2. (2) RedirectionGuardPolicy: 1.

### 06. `code_06_system_audit_credssp_dma_elam_guard.py` (CIS 4.10.4–4.10.19 | Notes [7, 8])
Logs full process creation command lines, blocks vulnerable CredSSP clients, blocks IEEE 1394 DMA devices (BitLocker BL), enforces ELAM boot driver checks, and disables cross-device CDP; trade-off is legacy FireWire devices stop working. Async Q&A: (1) ELAM DriverLoadPolicy: 3. (2) CredSSP AllowEncryptionOracle: 0.

### 07. `code_07_internet_comm_kerberos_lsass_and_logon.py` (CIS 4.10.20–4.10.44 | Notes [8, 9, 10, 11, 12])
Blocks custom SSP/AP injection into LSASS, hides sign-in usernames and network UI, disables Convenience PIN/Picture password, requires password on wake, enforces RPC authentication, and locks NTP server; trade-off is slightly slower login typing without username hints. Async Q&A: (1) AllowCustomSSPsAPs: 0. (2) Convenience PIN registry: AllowDomainPINLogon=0.

### 08. `code_08_bitlocker_fve_encryption_and_recovery.py` (CIS 4.11.7–4.11.8 | Notes [13, 14, 15])
Enforces 48-digit recovery passwords on OS drives, blocks unencrypted removable drive writes, mandates XTS-AES 128/256-bit ciphers, hides password reveal eye icons, and disables local security questions; trade-off is non-BitLocker USB sticks become read-only. Async Q&A: (1) OSRecoveryKey value: 0. (2) XTS-AES 256-bit integer: 7.

### 09. `code_09_winget_eventlogs_and_smartscreen.py` (CIS 4.11.5–4.11.27 | Notes [12, 13, 16, 17])
Blocks AutoPlay on all drives, disables winget hash overrides and ms-appinstaller protocol, sizes Security event logs to >=196,608 KB, enforces non-bypassable SmartScreen, and blocks consumer MSA auth; trade-off is higher disk usage for audit logs. Async Q&A: (1) Security log minimum KB: 196,608. (2) AutoPlay all drives value: 255.

### 10. `code_10_rdp_session_security_and_timeouts.py` (CIS 4.11.30–4.11.35 | Notes [18, 19])
Disables incoming RDP connections, blocks drive/COM/LPT/PnP/clipboard redirection, mandates SSL + NLA + High encryption, and enforces <=15m idle and 1m disconnected session timeouts; trade-off is remote troubleshooting requires approved MDM/PAM tools. Async Q&A: (1) NLA registry: UserAuthentication=1. (2) Disconnected session limit: 60000 ms (1 min).

### 11. `code_11_store_arso_powershell_and_winrm.py` (CIS 4.11.36–4.11.55 | Notes [20, 21, 22])
Disables Automatic Restart Sign-On (ARSO), enables PowerShell Script Block Logging and Transcription, and disables WinRM Basic auth, unencrypted traffic, and Remote Shell; trade-off is larger PowerShell transcript log storage. Async Q&A: (1) ARSO registry: DisableAutomaticRestartSignOn=1. (2) PowerShell logging profile: Level 2.

### 12. `code_12_advanced_audit_policy_baseline.py` (CIS 6.1–6.27 | Notes [22, 23, 24, 25])
Configures all 27 Advanced Audit Policy subcategories across Logon, Account Management, Process Creation, Removable Storage, Firewall rules, and System Integrity; trade-off is increased SIEM ingestion volume. Async Q&A: (1) Verification CLI: auditpol.exe /get /category:*. (2) Logon audit mode: Success and Failure.

### 13. `code_13_silent_bitlocker_camera_and_config_refresh.py` (CIS 8.1–8.3, 12.1, 15.1–15.2 & 22.1 | Notes [25, 26])
Enables silent BitLocker encryption for standard users, disables device camera (L2), enforces <=90-minute MDM Config Refresh against drift, and blocks Internet Peering Delivery Optimization; trade-off is webcam apps stop working when L2 camera block is active. Async Q&A: (1) Max Config Refresh cadence: 90 minutes. (2) Prohibited DO Download Mode: 3.
### 14. `code_14_device_guard_vbs_credential_guard_dma.py` (CIS 23.1–23.4, 27.1 & 33.1–33.5 | Notes [26, 27])
Enables System Guard Secure Launch, VBS, Credential Guard with UEFI lock, strict Kernel DMA Protection (Block all), and disables Cortana/Spotlight/Feedback; trade-off is UEFI lock requires physical BIOS interaction to disable. Async Q&A: (1) Credential Guard UEFI lock value: LsaCfgFlags=1. (2) DMA Enumeration Policy: 0.

### 15. `code_15_firewall_domain_private_public_profiles.py` (CIS 37.1–37.23 | Notes [27, 28, 29])
Enforces Windows Defender Firewall across Domain, Private, and Public profiles with default inbound Block, separate >=16,384 KB logs, and disabled local rule merging on Public networks; trade-off is local admin firewall rules are ignored on public Wi-Fi. Async Q&A: (1) Minimum firewall log size: 16,384 KB. (2) Public AllowLocalPolicyMerge: 0.

### 16. `code_16_lanman_smb311_and_auth_rate_limiter.py` (CIS 45.1–45.7, 46.1–46.7 & 47.1 | Notes [29, 30, 31])
Mandates SMB 3.1.1 dialect (785) and SMB encryption, enables >=2000ms Auth Rate Limiter against brute-force attacks, disables Remote Mailslots, and blocks insecure guest logons; trade-off is legacy NAS devices without SMB 3.1.1 cannot connect. Async Q&A: (1) SMB 3.1.1 decimal value: 785. (2) Minimum Auth Rate Limiter delay: 2000 ms.

### 17. `code_17_local_security_options_ntlmv2_and_sam.py` (CIS 49.1–49.24 | Notes [31, 32, 33, 34])
Disables Guest account, enforces <=900s inactivity lock, requires CTRL+ALT+DEL and always-on SMB signing, blocks anonymous SAM enumeration, and enforces NTLMv2-only with 128-bit NTLMSSP; trade-off is legacy NTLMv1 apps fail authentication. Async Q&A: (1) LmCompatibilityLevel for NTLMv2 only: 5. (2) Max inactivity limit: 900 seconds.

### 18. `code_18_uac_elevation_and_secure_desktop.py` (CIS 49.25–49.32 | Notes [34])
Hardens UAC by forcing admin consent on Secure Desktop, auto-denying standard user elevation requests, enabling Admin Approval Mode for built-in Admin, and enforcing EnableLUA; trade-off is standard users cannot self-elevate installers. Async Q&A: (1) ConsentPromptBehaviorUser value: 0. (2) PromptOnSecureDesktop value: 1.

### 19. `code_19_lsa_ppl_appstore_and_msi_elevation.py` (CIS 50.1, 54.1 & 55.1–55.7 | Notes [35])
Locks LSASS as Protected Process Light (RunAsPPL=1 with UEFI lock), blocks non-admin Store installs and Game DVR, and disables AlwaysInstallElevated privilege escalation; trade-off is unsigned LSA plugins cannot load. Async Q&A: (1) AlwaysInstallElevated value: 0. (2) RunAsPPL UEFI lock value: 1.

### 20. `code_20_privacy_search_phishing_and_sudo_block.py` (CIS 68.1, 69.1–69.5, 73.1–73.4, 75.1, 77.1.1–77.1.4 & 80.1 | Notes [36, 37])
Mandates encrypted IPPS printing, blocks cross-device clipboard/Advertising ID/encrypted file indexing, enables SmartScreen Enhanced Phishing Protection, and disables Windows 11 sudo.exe; trade-off is developers cannot use native Windows sudo. Async Q&A: (1) Sudo Enabled registry: 0. (2) Encrypted store indexing: 0.

### 21. `code_21_system_telemetry_and_services_hardening.py` (CIS 81.1–81.8 & 82.1–82.40 | Notes [37, 38, 39, 40, 41, 42, 43])
Forces Location Off, restricts telemetry to Basic, blocks OneDrive sync (L2), and disables 40 unnecessary services (Bluetooth, Spooler, RemoteRegistry, WinRM, SSH, Xbox, IIS) via Start=4; trade-off is local printing and Bluetooth audio stop when L2 services are disabled. Async Q&A: (1) Disabled service Start value: 4. (2) AllowLocation value: 0.

### 22. `code_22_user_rights_privilege_assignment.py` (CIS 90.1–90.35 | Notes [43, 44, 45, 46, 47])
Enforces least-privilege SID assignments across all 35 User Rights, setting Act As Part Of OS, Create Token, Lock Memory, and Trusted Credential Manager to 'No One' while denying network/RDP logon to Guests and local accounts; trade-off is local accounts lose remote network access. Async Q&A: (1) Administrators SID: *S-1-5-32-544. (2) Guests SID: *S-1-5-32-546.

### 23. `code_23_hvci_windows_hello_and_sandbox.py` (CIS 91.1–91.2, 94.1, 95.1, 98.1–98.4, 99.1–99.2 & 102.1–102.2 | Notes [47, 48])
Enables Hypervisor Enforced Code Integrity (HVCI) with UEFI lock, blocks Wi-Fi Sense and Widgets, enforces >=6-char Windows Hello PIN with anti-spoofing and TPM, and isolates Windows Sandbox clipboard/network; trade-off is Sandbox has no internet access. Async Q&A: (1) Minimum Hello PIN length: 6. (2) Sandbox networking value: 0.

### 24. `code_24_windows_update_for_business_and_compliance.py` (CIS 104.1–104.5, 105.1 & 106.1.1–106.2.1.4 | Notes [49, 50])
Enforces automatic updates, defers feature updates >=180 days, disables preview builds and user pause UX, requires PIN for wireless display pairing, and enforces 7 Device Compliance health checks; trade-off is non-compliant devices lose Conditional Access immediately. Async Q&A: (1) Feature update deferral: >=180 days. (2) Compliance health checks count: 7.

### 25. `code_25_windows_laps_password_rotation_guard.py` (CIS 107.1–107.6 | Notes [50, 51])
Configures Windows LAPS to back up passwords strictly to Entra ID (Azure AD), rotate every <=30 days with >=15-character complexity, and reset/logoff within <=8 hours post-authentication; trade-off is offline devices cannot sync rotated passwords until reconnected. Async Q&A: (1) Entra ID BackupDirectory value: 1. (2) Max post-auth reset delay: 8 hours (never 0).
