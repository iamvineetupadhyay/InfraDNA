# Reporting security issues

Please keep potential vulnerabilities out of public issues, discussions and pull requests.

1. Go to [Security advisories](https://github.com/iamvineetupadhyay/InfraDNA/security/advisories). If **Report a vulnerability** is available, use it to contact the maintainers privately.
2. If the button is missing, [open an issue](https://github.com/iamvineetupadhyay/InfraDNA/issues/new) asking only for a private reporting channel. Wait for a reply before sharing any details.
3. In the private report, include the InfraDNA version, operating system, impact and a minimal reproduction using invented hosts and values.

Never attach SSH keys, passphrases, dashboard session links, cloud credentials, unedited screenshots, real host inventories or complete logs. If you accidentally expose a credential, revoke or rotate it and notify the appropriate administrator.

## Keeping local data private

Run the dashboard on a trusted workstation. The loopback API requires a private session token for reads, downloads and writes. Keep the session link and the terminal that displays it private. Stop the server to invalidate the link. Keep the dashboard off public networks and shared proxies.

Automatic scans are opt-in per server. Use a least-privileged SSH account. Scheduled scans cannot request the one-time elevated socket check. Only grant recurring Docker access if the host owner permits it. Pause schedules and stop any separate runner before withdrawing access. Use a maintained Python build for sensitive environments.

Desktop alerts omit infrastructure details. Feedback stays in the tab until you copy it yourself. Avoid copying sensitive content, particularly on machines with shared clipboard history or cloud sync.

Keep keys and inventories outside the checkout. Use a private directory for `INFRADNA_HOME` and restrict access to exported reports. Review even redacted content before sharing. Use synthetic examples in tests, screenshots and issue reports.

See [GitHub's private reporting guide](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-privately) for the reporting workflow.
