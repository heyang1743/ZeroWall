# Security & Code Signing Policy / 安全与防误报说明

## Pure User-Mode Architecture
**ZeroWall** is a **100% open-source (GPLv3), pure user-mode** smart firewall for Windows 10/11:
- **Zero kernel drivers (`.sys`)** — uses only official Windows Filtering Platform (`Fwpm*`), ETW (`Microsoft-Windows-DNS-Client`), and IP Helper APIs.
- **Zero telemetry, zero ads, zero obfuscation/packers** — all source code is publicly auditable on GitHub.
- **PE Security Mitigations** — official releases are compiled with MSVC Control Flow Guard (`/guard:cf`), High-Entropy 64-bit ASLR (`/DYNAMICBASE /HIGHENTROPYVA`), DEP (`/NXCOMPAT`), and Hardware-enforced Stack Protection (`/CETCOMPAT`).

---

## Verifying Downloads & Reproducible Builds
Every official release includes `SHA256SUMS.txt` and is built via public **GitHub Actions** (`.github/workflows/ci-release.yml`) with **GitHub Build Provenance Attestation**.

To verify a downloaded file in PowerShell:
```powershell
Get-FileHash .\ZeroWall-1.1.5-windows-x64-setup.exe -Algorithm SHA256
```
Compare the output against `SHA256SUMS.txt` attached to the official GitHub Release.

---

## Antivirus False Positives (杀毒软件误报说明与申诉)
Because ZeroWall is a firewall that legitimately interacts with Windows Filtering Platform (WFP), Windows Services (`ZeroWallSvc`), and ETW network telemetry, **unsigned community builds** may occasionally trigger heuristic false positives in antivirus engines (e.g., McAfee, Windows Defender SmartScreen, 360, or Huorong).

### Code Signing Policy
- Free code signing for official GitHub Actions releases is planned via **SignPath Foundation** (<https://signpath.org/>) for open-source projects, with signing policy restricted strictly to automated tag builds from `main`.
- **Members**: Repository maintainers (`heyang1743`) review and approve all releases.

### Official False-Positive Reporting Channels
If your antivirus flags an official release whose SHA-256 matches `SHA256SUMS.txt`, you can verify it on [VirusTotal](https://www.virustotal.com/) and report the false positive directly to the vendor:
- **Microsoft Defender / SmartScreen**: <https://www.microsoft.com/en-us/wdsi/filesubmission>
- **McAfee**: Submit ZIP (password `infected`) + GitHub repo link to `virus_research@mcafee.com`
- **Huorong (火绒)**: Submit via Huorong client feedback or official forum
- **360 Safe**: <https://open.soft.360.cn/>

---

## Reporting a Security Vulnerability
Please **do not** open public issues for security vulnerabilities. Report privately via GitHub Security Advisories (`Security → Advisories → Report a vulnerability`) in this repository, including reproduction steps and affected version.
