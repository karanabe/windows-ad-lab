<h1 align="center">Windows Active Directory Lab</h1>

[日本語](README.ja.md) · [All guides](https://ad-lab.foundation2.dev/)

Build an isolated Windows Server 2025 VM named `DC01` on Hyper-V. This lab sets up Active Directory, DNS, auditing and a certificate authority for learning and testing.

## Build your first lab

Follow the **[five-step quick start](https://ad-lab.foundation2.dev/setup/quick-start/)** from a WSL2 tab in Windows Terminal running as administrator. Start `pwsh.exe` there and continue through checkpoint `06-ADCS-HTTP-CDP`.

- [Host requirements and WSL2 setup](https://ad-lab.foundation2.dev/setup/wsl2/)
- [Connect to DC01 with PowerShell Direct](https://ad-lab.foundation2.dev/setup/powershell-direct/)
- [Domain, users and groups at checkpoint 06](https://ad-lab.foundation2.dev/setup/baseline/)
- [Host validation and logs](https://ad-lab.foundation2.dev/verification/logs/) · [Guest logs and validation JSON](https://ad-lab.foundation2.dev/verification/guest-logs/)

Keep `DC01` on the private switch after Windows Update. The domain controller and certificate authority share a VM, and new users share an initial password. Checkpoints are not backups.

## Optional tasks after setup

- [Update the clone or recover the lab](https://ad-lab.foundation2.dev/verification/recovery/)
- [Install, validate and restore](https://ad-lab.foundation2.dev/scenarios/usage/) · [Scenario catalog](scenarios/README.md)
- [Add a scenario](https://ad-lab.foundation2.dev/scenarios/adding/) · [Contributor workflows](CONTRIBUTING.md)

## License

This project is licensed under the [MIT License](LICENSE).
