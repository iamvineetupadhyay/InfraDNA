# Reporting security issues

Please keep potential vulnerabilities out of public issues, discussions and pull requests.

1. Go to [Security advisories](https://github.com/iamvineetupadhyay/InfraDNA/security/advisories). If **Report a vulnerability** is available, use it to contact the maintainers privately.
2. If the button is missing, [open an issue](https://github.com/iamvineetupadhyay/InfraDNA/issues/new) asking only for a private reporting channel. Wait for a reply before sharing any details.
3. In the private report, include the InfraDNA version, operating system, impact and a minimal reproduction using invented hosts and values.

Never attach SSH keys, passphrases, dashboard session links, cloud credentials, unedited screenshots, real host inventories or complete logs. If you accidentally expose a credential, revoke or rotate it and notify the appropriate administrator.

## Keeping local data private

Run the dashboard on a trusted workstation. Other processes on that computer can read the loopback API. Keep the dashboard off public networks and shared proxies.

Keep keys and inventories outside the checkout. Use a private directory for `INFRADNA_HOME` and restrict access to exported reports. Review even redacted content before sharing. Use synthetic examples in tests, screenshots and issue reports.

See [GitHub's private reporting guide](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-privately) for the reporting workflow.
