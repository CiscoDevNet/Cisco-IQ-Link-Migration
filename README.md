# Cisco IQ Link Migration Toolset

[![License: Cisco Sample Code License](https://img.shields.io/badge/License-Cisco_Sample_Code_1.1-blue.svg)](https://developer.cisco.com/docs/licenses)
[![Python: 3.8+](https://img.shields.io/badge/Python-3.8%2B-brightgreen.svg)](https://www.python.org/)
[![Platform: Cross-Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20macOS%20%7C%20Linux-lightgrey.svg)]()

This repository contains automated migration and conversion utilities designed to accelerate customer transitions from legacy Cisco collector appliances (**Common Services Platform Collector / CSPC** and **CX Cloud Agent**) to **Cisco IQ Link**.

These utilities extract, transform, and normalize device inventories, management credentials, discovery schedules, and seed topologies into standard Cisco IQ Link CSV import templates.

---

## Table of Contents

- [Overview & Architecture](#overview--architecture)
- [Included Utilities](#included-utilities)
  - [1. cspc2iqlink.py (CSPC to IQ Link)](#1-cspc2iqlinkpy-cspc-to-iq-link)
  - [2. cxagent2iqlink.py (CX Agent to IQ Link)](#2-cxagent2iqlinkpy-cx-agent-to-iq-link)
- [Prerequisites & Requirements](#prerequisites--requirements)
- [Installation](#installation)
- [Usage Guide](#usage-guide)
  - [Migrating from CSPC](#migrating-from-cspc)
  - [Migrating from CX Cloud Agent](#migrating-from-cx-cloud-agent)
- [Generated Output Files](#generated-output-files)
- [Security & Compliance (Cisco S&TO / CSDL)](#security--compliance-cisco-sto--csdl)
- [Troubleshooting & FAQ](#troubleshooting--faq)
- [Contributing](#contributing)
- [License](#license)

---

## Overview & Architecture

Cisco IQ Link is Cisco's next-generation unified connectivity and telemetry ingestion framework. Migrating large enterprise network inventories manually through the web UI is time-consuming and error-prone. 

This repository automates the migration pipeline:

```
┌─────────────────────────────────┐
│ Legacy CSPC Appliance           │
│ ManagedDevicesCredentials.csv   │──┐
└─────────────────────────────────┘  │
                                     ├──► [ cspc2iqlink.py ]  ───┐
┌─────────────────────────────────┐  │                            │
│ Legacy CX Cloud Agent Appliance │──┘                            ├─► Cisco IQ Link Standard CSVs:
│ (Remote OpenSSH Extraction)     │───► [ cxagent2iqlink.py ] ───┘   ├── IQ_Link_Credentials_Import_*.csv
└─────────────────────────────────┘                                  ├── IQ_Link_Hosts_Import_*.csv
                                                                     └── IQ_Link_Discoveries_Import_*.csv
```

### Key Migration Capabilities:
* **Protocol Credential Grouping**: Consolidates duplicate device credentials across SSHv2, Telnet, SNMPv2c, SNMPv3, and HTTP/HTTPS into optimized, named credential sets.
* **Intelligent Subnet Grouping**: Condenses IP lists into `/16` wildcard patterns (`10.1.*.*`) and preserves explicit IP ranges (`10.0.0.1-10.0.0.50`) and FQDNs.
* **Algorithm Normalization**: Standardizes SNMPv3 Authentication (`MD5`, `SHA`, `SHA_256`, `SHA_384`, `SHA_512`) and Privacy (`DES`, `TDES`, `AES_128`, `AES_192`, `AES_256`) algorithms to match IQ Link schema standards.
* **Cron Expression Sanitization**: Maps day-of-week tokens (e.g., `MON-FRI`, `SUN=0`) into normalized cron schedules accepted by IQ Link.
* **Automated Key Management**: Automatically generates and deploys isolated Ed25519 SSH keypairs for non-interactive data extraction from CX Agent servers.

---

## Included Utilities

| Script | Source Platform | Input Source | Generated IQ Link Artifacts |
|---|---|---|---|
| **`cspc2iqlink.py`** | Cisco CSPC (All versions) | `ManagedDevicesCredentials.csv` export | • `IQ_Link_Credentials_Import_<timestamp>.csv`<br>• `IQ_Link_Hosts_Import_<timestamp>.csv` |
| **`cxagent2iqlink.py`** | Cisco CX Cloud Agent | Remote CX Agent over OpenSSH / SCP | • `IQ_Link_Credentials_Import_<timestamp>.csv`<br>• `IQ_Link_Hosts_Import_<timestamp>.csv`<br>• `IQ_Link_Discoveries_Import_<timestamp>.csv`<br>• Raw JSON/CSV backup archives |

---

## Prerequisites & Requirements

### System Requirements:
* **Python**: Python 3.8 or higher (Standard library only; **no external `pip` dependencies required**).
* **Operating System**: Windows 10/11, macOS, or Linux.
* **OpenSSH Client** (for `cxagent2iqlink.py` only):
  * **Linux / macOS**: Pre-installed (`ssh`, `ssh-keygen`, `scp`).
  * **Windows**: Native OpenSSH Client feature. To verify or enable in PowerShell (Run as Administrator):
    ```powershell
    Get-WindowsCapability -Online | Where-Object Name -like 'OpenSSH.Client*'
    Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0
    ```

---

## Installation

Clone the repository to your local administrative workstation:

```bash
git clone https://github.com/CiscoDevNet/Cisco-IQ-Link-Migration.git
cd Cisco-IQ-Link-Migration
```

Ensure the scripts have execution permissions (Linux/macOS):

```bash
chmod +x cspc2iqlink.py cxagent2iqlink.py
```

---

## Usage Guide

### Migrating from CSPC

#### Step 1: Export Managed Devices from CSPC
1. Log in to the CSPC Web Administration UI.
2. Navigate to **Settings / Add/Import Credentials** > **Export**.
3. Export the device inventory as **`ManagedDevicesCredentials.csv`**.

#### Step 2: Run `cspc2iqlink.py`
Run the converter against the exported file:

```bash
python cspc2iqlink.py ManagedDevicesCredentials.csv
```

**Custom Output Directory:**
```bash
python cspc2iqlink.py /path/to/ManagedDevicesCredentials.csv /path/to/output_folder/
```

**Automated / CI/CD Mode (Bypass Interactive Security Prompt):**
```bash
python cspc2iqlink.py ManagedDevicesCredentials.csv --yes
```

---

### Migrating from CX Cloud Agent

`cxagent2iqlink.py` connects directly to the CX Cloud Agent virtual machine over SSH, safely dumps the local credential and discovery stores, downloads the raw payloads, and compiles the IQ Link import files.

#### Interactive Execution:
```bash
python cxagent2iqlink.py
```

#### Workflow Walkthrough:
1. **Preflight**: Validates OpenSSH client tools (`ssh`, `ssh-keygen`, `scp`).
2. **Prompts**: Prompts for the CX Agent IP address and SSH port (default: `22`).
3. **SSH Key Setup**: Generates an isolated `~/.ssh/cxagent_id_ed25519` keypair and deploys the public key to `cxcadmin@<CX_AGENT_IP>`.
4. **Data Extraction**: Extracts credentials (`cxagent_device_credentials_*.json`), discovery schedules (`cxagent_discovery_schedule_*.csv`), and topology configurations.
5. **Security Acknowledgment**: Prompts for Cisco S&TO / CSDL compliance approval to write plaintext credentials.
6. **Conversion**: Generates IQ Link import files into your local working directory or `Downloads` folder.

---

## Generated Output Files

Output files are timestamped (`YYYYMMDD_HHMMSS`) to prevent overwriting existing batches:

| Output File | Destination IQ Link Import Tab | Description |
|---|---|---|
| **`IQ_Link_Credentials_Import_<timestamp>.csv`** | **Settings** > **Credentials** > **Import** | Contains grouped credential sets (SSHv2, Telnet, SNMPv2c, SNMPv3, HTTP/HTTPS) with normalized algorithms and IP include patterns. |
| **`IQ_Link_Hosts_Import_<timestamp>.csv`** | **Discovery** > **Hosts** > **Import** | Contains unique IP addresses and FQDNs for direct batch host discovery. |
| **`IQ_Link_Discoveries_Import_<timestamp>.csv`** | **Discovery** > **Discoveries** > **Import** | *(CX Agent only)* Contains multi-hop seed IP topology discovery definitions, protocols, and normalized cron schedules. |

---

## Security & Compliance (Cisco S&TO / CSDL)

In accordance with **Cisco Security & Trust Organization (S&TO)** and **Cisco Secure Development Lifecycle (CSDL)** standards:

1. **Explicit Approval Gate**:
   Because legacy collector configs store credentials that must be decrypted to populate IQ Link's CSV import format, both scripts enforce an explicit confirmation gate before writing plaintext credentials to disk.
2. **Restricted File Permissions**:
   On Unix-like operating systems (Linux/macOS), all generated credential files are created with strict file permissions (`0600` / `rw-------`) via `os.umask(0o077)`.
3. **Operator Responsibility**:
   * Store generated CSV files on encrypted volumes.
   * Immediately import the CSV files into Cisco IQ Link.
   * Securely delete (shred) the plaintext CSV files from the local workstation after verification.

---

## Troubleshooting & FAQ

### Q: Why did `cspc2iqlink.py` exit with code 2 without creating files?
**A:** The operator declined the security acknowledgment prompt to export unencrypted credentials. To execute in non-interactive automation environments, pass the `--yes` or `-y` flag.

### Q: How does the script handle SNMPv3 algorithms?
**A:** The scripts map non-standard strings (e.g., `SHA1`, `SHA-256`, `AES128`, `3DES`) into strict IQ Link tokens (`SHA`, `SHA_256`, `AES_128`, `TDES`).

---

## License

This project is licensed under the **Cisco Sample Code License, Version 1.1**. See the [LICENSE](LICENSE) file or visit [https://developer.cisco.com/docs/licenses](https://developer.cisco.com/docs/licenses) for details.
