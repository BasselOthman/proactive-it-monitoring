# Phase 1: WinRM & Active Directory GPO Setup Template

This guide walks through configuring agentless, least-privilege WinRM monitoring across an Active Directory domain (`corp.example.com`) using **Security Filtering** so you can pilot on specific machines without moving computer objects out of `CN=Computers`.

---

## Step 1: Create the Monitoring Account & Security Group (on your Domain Controller)

Open **Active Directory Users and Computers** (`dsa.msc`):

1. **Create the least-privilege service account:**
   - Recommended OU: `OU=IT Management,DC=corp,DC=example,DC=com` (or `Users`)
   - Username / Logon name: `svc_itmonitor` (`svc_itmonitor@corp.example.com`)
   - Set a strong password, check **Password never expires** (or manage via gMSA / rotation policy), and **User cannot change password**.
   - **Group membership:** Leave it in `Domain Users` **only** — do **not** add it to `Domain Admins`.

2. **Create the target security group:**
   - Recommended OU: `OU=IT Groups,DC=corp,DC=example,DC=com`
   - Group name: `GRP_WinRM_Monitored`
   - Group scope: **Global** | Group type: **Security**
   - Add **2 pilot computer accounts** first (change **Object Types** to include **Computers**), then expand incrementally.

---

## Step 2: Create & Scope the GPO

Open **Group Policy Management** (`gpmc.msc`):

1. Right-click your domain root (`corp.example.com`) → **Create a GPO in this domain, and Link it here...**
2. Name it: `Proactive - WinRM Monitoring`
3. Under **Scope → Security Filtering**:
   - Remove `Authenticated Users`.
   - Add `GRP_WinRM_Monitored` (include **Groups** in Object Types).
4. Under **Delegation**:
   - Add `Authenticated Users` with **Read** permission (required so computer accounts can read the GPO).

---

## Step 3: Configure the GPO Settings

Edit `Proactive - WinRM Monitoring`:

### 3A. Enable WinRM Listener
- Path: `Computer Configuration → Policies → Administrative Templates → Windows Components → Windows Remote Management (WinRM) → WinRM Service`
- Enable **Allow remote server management through WinRM**
  - **IPv4 filter:** `*` *(specifies local listening interfaces; Windows Firewall below restricts the remote source IP)*

### 3B. Set WinRM Service to Automatic
- Path: `Computer Configuration → Policies → Windows Settings → Security Settings → System Services`
- Set **Windows Remote Management (WS-Management)** to **Automatic**.

### 3C. Restrict WinRM Inbound Firewall Rule to Monitoring Server IP Only
- Path: `Computer Configuration → Policies → Windows Settings → Security Settings → Windows Defender Firewall with Advanced Security → Inbound Rules`
- Create a predefined rule for **Windows Remote Management (HTTP-In)** (`TCP 5985`, Domain/Private).
- Under **Scope → Remote IP address**, restrict to **only** your monitoring server IP (e.g., `10.0.0.10`).

### 3D. Grant Least-Privilege Local Access to `CORP\svc_itmonitor`
- Path: `Computer Configuration → Preferences → Control Panel Settings → Local Users and Groups`
- Add `CORP\svc_itmonitor` (`Action: Update`) to:
  - `Remote Management Users (built-in)`
  - `Performance Monitor Users (built-in)`
  - `Event Log Readers (built-in)`

---

## Step 4: Apply & Verify

1. Reboot pilot PCs (required once for new AD computer group membership) or run `gpupdate /force` as Administrator.
2. From the monitoring server (`MON-SERVER`), validate connectivity:
   ```powershell
   $cred = Get-Credential 'CORP\svc_itmonitor'
   .\scripts\Test-WinRMPilot.ps1 -Computers @('WORKSTATION-01', 'WORKSTATION-02') -Credential $cred
   ```
