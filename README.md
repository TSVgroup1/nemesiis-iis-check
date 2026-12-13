# NemesIIS compromise check for IIS servers

A free, read-only PowerShell script that checks a Windows IIS server for exploitation of **NemesIIS (CVE-2026-142748)** and collects the evidence an investigator needs.

Built by the [TSV Group](https://tsvgroup.co) incident response team from live NemesIIS cases. Background: [Inside a NemesIIS Intrusion and the ASTRA Backdoor](https://tsvgroup.co/blog/nemesiis-intrusion-astra-backdoor).

| | |
|---|---|
| Script | `tsv_iis_nemesiis_check.ps1` |
| Version | 1.0.3 (2026-12-11) |
| SHA-256 | `453cb6dd4e0de380e7aea6401418052b6946d980b9019ea2c310a9aeef3c887b` |
| Runs on | Windows Server 2008 R2 to 2025, PowerShell 2.0 and later |

## What it checks

- **IIS logs (every site):** exploit requests, the source IPs, and which requests compiled. In this exploit, HTTP 500 means the attacker's code ran.
- **Temporary ASP.NET Files:** compiled exploit pages left behind.
- **Temp folders:** command-output files (`o`, `e`, `o_*.txt`) and dropped tools or backdoors (ASTRA / FinalNimAgent, GodPotato, miners, web shells), by name, path, hash and strings.
- **ASP.NET event 1309:** the attacker's IP, the request, and the account the code ran as.
- **Process traces:** `w3wp.exe` starting cmd, PowerShell, certutil and similar (Security 4688, Sysmon 1), plus suspicious PowerShell script blocks.
- **Persistence:** new services, scheduled tasks, Run keys, account changes, log clearing.
- **Live state:** processes, connections, DNS cache, and known NemesIIS IPs, domains and hashes.
- **Exposure:** Windows 2012 / 2012 R2 (no patch), app pools running as SYSTEM or admin accounts, IIS on a domain controller, explicit machine keys to rotate.

## Safety

- Read-only. Nothing on the server is changed, stopped or restarted, and IIS is not touched.
- Writes only to `C:\TSV_NemesIIS` and runs at low priority.
- Passwords and machine-key values are removed from the configuration copies.
- Nothing is sent anywhere. All output stays on the server.

## How to run

1. Copy `tsv_iis_nemesiis_check.ps1` to the server, for example `C:\TSV\`, and check the hash:
   ```powershell
   Get-FileHash C:\TSV\tsv_iis_nemesiis_check.ps1
   ```
   On 2008 R2: `certutil -hashfile C:\TSV\tsv_iis_nemesiis_check.ps1 SHA256`
2. Open PowerShell as Administrator and run:
   ```powershell
   powershell -ExecutionPolicy Bypass -File C:\TSV\tsv_iis_nemesiis_check.ps1 -Yes
   ```
   A run takes about 5 to 30 minutes, depending on the size of the IIS logs.
3. Run it on every IIS server, including each web farm member.

When it finishes, `C:\TSV_NemesIIS\` holds:

| File | Contents |
|---|---|
| `..._FINDINGS.txt` | The verdict and graded results (HIGH / MED / INFO) |
| `..._HUNT.zip` | Findings, CSV tables and copies of suspicious files (small) |
| `..._LOGS.zip` | IIS logs from the start date and the event logs (can be large) |

## Reading the verdict

| Verdict | Meaning |
|---|---|
| **COMPROMISE INDICATORS FOUND** | At least one HIGH result. Do not reboot, clean, reimage or patch yet: take the server off the internet and preserve it. The compiled payloads, output files, event 1309 and memory are the evidence. |
| **EXPLOITATION ATTEMPT SEEN (review)** | Exploit requests reached the server, but all got 404. |
| **REVIEW NEEDED** | Exposure or items to check, for example an unpatched 2012 R2 server or a privileged app pool. |
| **NO INDICATORS FOUND** | Nothing found. A clean result is not proof that the server was not compromised. |

**Patching is not enough.** NemesIIS operators steal ASP.NET machine keys, and a stolen key still works after the patch. After patching, rotate the machine keys and clear the compiled-code cache.

## Options

| Option | Purpose |
|---|---|
| `-HuntOnly` | Check only, no log archive (fast) |
| `-Since 2026-12-05` | Start of the period to check (default 2026-12-01) |
| `-LogDir D:\IISLogs` | Extra IIS log folder, if logs are moved or shipped elsewhere |
| `-MaxLogGB 20` | Size cap for IIS logs in the LOGS archive (default 5 GB, newest first) |
| `-ExtraIoc C:\TSV\iocs.txt` | Extra indicators, one per line (IP, domain, SHA-256 or text) |
| `-OutDir DIR` | Output folder (default `C:\TSV_NemesIIS`) |
| `-Keep` | Keep the working folder as well as the archives |
| `-Yes` | Do not ask for confirmation |

## Notes

- **Antivirus:** the script searches for exploit and malware strings, so it stores them encoded and decodes them only in memory. If your antivirus still quarantines it, add a temporary exclusion for the file hash and remove it after the run.
- **Missing logs:** if IIS logging was off, or the logs were deleted or rolled over, the log check cannot see the exploit. The file and event checks still run.
- **Process auditing:** 4688 with command line, or Sysmon, makes the result much stronger. Without them, commands run through IIS leave no process trace.
- **Headers are not logged:** IIS logs record the URL, not request headers. NemesIIS operators put the command in a header, so the log shows that code ran, not which command.

## Need help?

If the verdict is HIGH, or you are not sure how to read the results, the TSV Group incident response team can review the output with you: [tsvgroup.co](https://tsvgroup.co).

## License

MIT. Provided as is, without warranty. Use it at your own risk and with authorization for the systems you run it on.
