# InfraDNA 0.2.0

**See what's running on a Linux server and spot what changed.** InfraDNA takes read-only inventory snapshots over SSH or locally on Linux. Review multiple servers, schedule automatic snapshots and investigate changes from a private dashboard. Open the dashboard to follow an Nginx route, find the process behind a listening port, or compare two deployments.

[Install](#install-and-start) · [Connect a host](#connect-a-linux-server) · [Schedules and alerts](#schedules-and-alerts) · [Try the demo](#try-the-demo-without-a-server) · [CLI commands](#cli-guide) · [Exports](#compare-and-export) · [Troubleshooting](#troubleshooting) · [Feedback](#feedback-and-security)

This guide covers the 0.2.0 source tree. Use a Python 3.10+ virtual environment and run these commands from a [source checkout](#install-from-source). For the last published release, use `python -m pip install infradna`. The version on [PyPI](https://pypi.org/project/infradna/) may be older and may require a newer Python.

```sh
python -m pip install .
infradna dashboard
```

Open the private link printed in your terminal. Preview the [server list](https://github.com/iamvineetupadhyay/InfraDNA/blob/main/docs/servers.png), [schedules](https://github.com/iamvineetupadhyay/InfraDNA/blob/main/docs/schedules.png) and [change alerts](https://github.com/iamvineetupadhyay/InfraDNA/blob/main/docs/alerts.png) using fictional data. The [earlier demo](https://github.com/iamvineetupadhyay/InfraDNA/blob/main/docs/demo.webm) shows the inventory and map workflow.

| Question | Where to look |
| --- | --- |
| What's listening on this port? | **Overview** lists sockets, visible process owners and coverage gaps. |
| Where does this request go? | **Infrastructure map** shows configured Nginx routes, inferred backends and Docker connections. |
| What changed since yesterday? | **Changes** compares two snapshots of the same host. |
| What would I need to rebuild? | **Exports** offers inventory reports, Mermaid diagrams and a Docker Compose draft for review. |

No remote agent, telemetry or cloud account is required. Snapshots stay on the computer running InfraDNA. InfraDNA does not back up application data or deploy a recovery draft.

## Install and start

The controller runs on **Python 3.10 or newer** on Windows, macOS or Linux. Prefer a security-maintained Python release. Python 3.10 is included for compatibility and has [reached upstream end of life](https://devguide.python.org/versions/). Use a vendor-maintained build or an isolated supported interpreter for sensitive work. For remote scans, install the OpenSSH client (`ssh` and `ssh-keygen`) on this computer. Local scans require Linux. The [PyPI package](https://pypi.org/project/infradna/) includes the dashboard, so you can skip Node.js unless you're editing the frontend.

Clone the repository once. Both platform-specific examples below assume you are in the folder containing `pyproject.toml`. When upgrading, stop the previous process and back up the private inventory directory first. Existing profiles and snapshots are reused. Schedules start empty.

```sh
git clone https://github.com/iamvineetupadhyay/InfraDNA.git
cd InfraDNA
```

### Windows PowerShell

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install .
.\.venv\Scripts\infradna.exe dashboard
```

To choose a specific installed interpreter, replace `py -3` with e.g. `py -3.11`. These commands work without activating a PowerShell script. For the shorter commands below, activate the environment with `.\.venv\Scripts\Activate.ps1` or replace `infradna` with `.\.venv\Scripts\infradna.exe`.

### Linux or macOS

```sh
python3 --version
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
infradna dashboard
```

### Open your dashboard

Open the **private session link printed in the terminal**. Keep the terminal running. The browser removes the session token from the address bar and keeps it in that tab. Never share the link, including in a screenshot.

The default address is `http://127.0.0.1:9090/`. The address alone only opens a locked screen. Starting with 0.2.0, all inventory reads and downloads require the private link, including in read-only mode. Use `Ctrl+C` to stop the dashboard. After restarting, open the new link.

```sh
infradna dashboard --port 9091
```

To disable writes and scheduling in this dashboard process, start with `infradna dashboard --read-only`. This does not stop a separate scheduler. Use a trusted computer. Keep the dashboard on loopback and off public proxies.

## Connect a Linux server

Only scan systems you administer or have permission to inspect. For a first connection with a PEM file, the dashboard is the easiest route.

1. Open **Hosts** and enter the server IP or DNS name and SSH user. Common EC2 usernames are `ubuntu` for Ubuntu and `ec2-user` for Amazon Linux. Check your image's documentation.
2. Select **Choose PEM or SSH key** and choose the local file. Alternatively, use an SSH agent or your default keys. Never paste a private key into the browser. The profile stores the file path, so leave the key in place.
3. If needed, open **Advanced settings** to set a profile name such as `staging` and a custom port. Select **Test & save**.
4. For a new host, compare the displayed ED25519 **server** fingerprint with a trusted source, such as your administrator or the [EC2 system log](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/connection-prereqs-general.html). The PEM key pair fingerprint identifies a different key. Choose **Fingerprint matches · connect** only after verification. Stop if the key changes unexpectedly.
5. Select **Scan** next to the saved profile. Review collector permissions and select **Start scan**. Leave Docker and elevated process visibility off unless you have explicit authorization.
6. Open **Overview** and review collector status before interpreting the map. Run another scan of the same profile to use **Changes**.

A trusted OpenSSH `known_hosts` entry or a previously verified host key works automatically. AWS CLI setup is optional. To use **Verify new EC2 hosts automatically with AWS CLI**, configure the correct AWS account and region with `ec2:DescribeInstances` and `ec2:GetConsoleOutput` access. Manual verification remains available without AWS credentials.

## Schedules and alerts

### Manage multiple servers

**Servers** shows each profile's latest scan status, material changes and next scheduled run. Use search or the status filter, then open a server name to see its inventory. A scan status describes the last collection, not current uptime. Archived snapshots can be viewed even if no matching SSH profile is configured.

Select up to eight available servers and choose **Scan selected** to queue the default collectors. This action excludes Docker and sudo. For other permissions choose **Scan** on a single server. `infradna dashboard --parallel 2` allows two concurrent jobs. The limit is four workers and eight queued or running jobs per process.

### Schedule automatic snapshots

1. In **Schedules**, choose **Set schedule** for a registered server or local Linux target.
2. Choose hourly, daily, weekly, or a custom interval of 5 to 43,200 minutes. The optional first run uses your browser's local time. Daily and weekly mean fixed intervals of 24 hours and 7 days, so the displayed local hour may shift with daylight saving time.
3. Select collectors. Docker requires explicit permission for recurring use. The one-time elevated socket check is unavailable to the scheduler.
4. Choose **Enable schedule**. Use **Edit schedule**, **Pause**, **Resume** or **Remove** to manage future runs. Removing a schedule preserves its snapshots. Cancel active jobs separately on **Servers**.

Schedules are stored in the local database. Keep the dashboard process running even if you close its tab, or use the separate foreground runner below on the same computer and with the same `INFRADNA_HOME`. No startup service or operating system task is installed. Without a running process, scans wait. On restart, the scheduler collects one overdue run per enabled profile and skips the rest of the backlog. Automatic scans use the saved SSH profile, so verify host identity and key availability before scheduling.

```sh
infradna schedule set staging --minutes 60 --collectors system,resources,network,services,nginx
infradna schedule list
infradna scheduler --parallel 2
```

The last command runs until you press Ctrl+C. To manage schedules from another terminal, use the same virtual environment.

```sh
infradna schedule pause staging
infradna schedule resume staging
infradna schedule remove staging
```

### Review local alerts

Open **Alerts** to filter by server or unread status. Choose **Review changes** to compare the exact snapshots behind an alert. The first scan for a collector set establishes a baseline. Later scans compare against the latest snapshot for the same host and collector set. Existing 0.1.5 snapshots can be baselines. The upgrade does not generate notifications for old history.

The inbox stores change counts, snapshot references, coverage changes and failed runs. Counts include changed fields and relationships. Unknown coverage alone does not imply a removal. Repeated identical coverage gaps and consecutive unread failures are grouped. Mark individual alerts or the inbox as read.

**Enable notifications** asks for browser permission. Notifications are optional, generic and limited to the current tab while the dashboard is reachable. They contain no server names, addresses, counts or secrets. Use **Turn off** to stop them. The local inbox works without browser permissions.

```sh
infradna alerts
infradna alerts --unread
infradna alerts --read 3
```

Replace `3` with an alert's `seq` value. Schedule and alert timestamps in CLI JSON are Unix seconds. If writes stop, check the [snapshot limit](#storage-and-cleanup).

## Try the demo without a server

Use a separate terminal in a [source checkout](#install-from-source) with its test dependencies installed. The demo writes two synthetic snapshots into `.demo` in the current directory. It does not connect to a host.

**PowerShell**

```powershell
.\.venv\Scripts\python.exe tests/demo.py
$env:INFRADNA_HOME = "$PWD\.demo"
.\.venv\Scripts\infradna.exe dashboard --read-only --port 9091
```

**Linux or macOS**

```sh
python tests/demo.py
INFRADNA_HOME="$PWD/.demo" infradna dashboard --read-only --port 9091
```

Open the terminal's private link, select **demo** under **Servers**, then choose **Changes**. You should see the example web image change from `v1` to `v2` and its published port from `8080` to `8081`. Close the demo terminal when done so subsequent commands use your regular inventory.

## CLI guide

These examples assume the virtual environment is active. Use `--help` on any command for its options.

```sh
infradna --help
infradna host add --help
infradna scan --help
infradna dashboard --help
```

### Scan over SSH

If you saved a profile in the dashboard, skip registration and use its name from `infradna host list`. For CLI registration, verify the server in OpenSSH `known_hosts` first. Replace the example hostname and username with yours. Omit `--key` for the SSH agent or default keys.

```sh
infradna host add staging --host staging.example.org --user ubuntu --key "$HOME/.ssh/staging.pem" --port 22
infradna host list
infradna scan --profile staging
infradna snapshots --profile staging
```

A scan prints the profile, snapshot ID, asset count and collector statuses. Save the ID for comparison or export. Registration alone does not test the connection. Use a different profile for a replacement machine.

### Choose what to collect

| Task | Command |
| --- | --- |
| Scan this Linux machine | `infradna scan --local` |
| Check only networking and Nginx | `infradna scan --profile staging --collectors network,nginx` |
| Add Docker inventory with existing permission | `infradna scan --profile staging --docker` |
| Allow the optional socket check for this SSH scan | `infradna scan --profile staging --privileged-owners` |
| Increase the command and overall timeouts in seconds | `infradna scan --profile staging --timeout 20 --total 120` |
| Scan two registered profiles concurrently | `infradna scan --profile staging --profile qa --parallel 2 --json` |
| List all saved snapshots | `infradna snapshots` |

The CLI and dashboard default to one target at a time. Use `--parallel` for up to four. The dashboard admits up to eight active or queued jobs. Timeouts default to 10 seconds per command and 60 seconds total. Each stdout and stderr stream is capped at 2 MiB. A transient SSH connection failure gets one retry. Authentication failures stop immediately. JSON mode writes one snapshot per line to stdout. Keep this output out of public logs.

## Collectors and permissions

| Collector | Coverage and limitations |
| --- | --- |
| system | hostname, os-release, kernel and uptime. Uptime is excluded from drift. |
| resources | nproc, /proc/meminfo and GNU df capacities. No instantaneous utilization. |
| network | iproute2 ip and ss for interfaces and TCP/UDP listeners. If available, lsof can match a missing process name by socket inode and protocol. A systemd cgroup identifies a service unit separately. Listening alone cannot prove public reachability. |
| services | systemctl service states. Systems without systemd may return unavailable. |
| nginx | Detects Nginx in standard configuration directories. Python 3 on the target enables nested includes, virtual hosts, location patterns, reverse proxies, upstream groups, Unix sockets, FastCGI, gRPC, redirects and static routes. Machines without Python 3 use a limited awk fallback. No Nginx reload, full config dump or elevated config access. |
| docker | Optional. Docker CLI via the target's local Unix socket. Containers, image references and digests, networks, volumes, mounts, published bindings, restart settings and environment variable names. Up to 256 containers, subject to limits. |

System, resources, network, services and Nginx run by default. **Docker daemon access is highly privileged.** Only with explicit authorization, add `--docker` or include docker in `--collectors`. Use only on hosts where this access is appropriate. No Docker socket is exposed over the network.

### Automatic discovery and permissions

Expand **Listening ports** and **Nginx routes** on Overview after a scan. Process names come only from socket evidence. The optional lsof query requests process names, protocol and file identifiers without command lines. PIDs and inodes are discarded. Missing names stay unknown, even when a service or Docker publication matches.

The **Process visibility** checkbox allows one fixed `sudo -n /usr/bin/ss -H -lntup` check for the current SSH scan, only if unprivileged discovery still lacks owners. It starts unchecked on each scan and is never stored on a host profile. The CLI equivalent is `--privileged-owners` with the network collector. The dashboard API accepts `"privileged_owners": true` only for a remote network scan. Use only with existing authorization. InfraDNA does not grant permissions or collect passwords. A denial leaves the ordinary results available. Do not give an account unrestricted sudo for discovery.

The Nginx reader uses the first main configuration found under /etc/nginx, /usr/local/nginx/conf, /usr/local/etc/nginx or /opt/nginx/conf. It expands includes in place under that tree, skips sensitive file extensions and limits traversal to 24 levels, 512 files and 4 MiB. It records selected routing fields, omitting redirect values, headers, credentials and upstream URL paths. Configurations elsewhere, inside containers or behind unreadable files may be invisible. A dynamic backend remains unresolved. Review coverage notes for skipped includes. The snapshot records configuration on disk and cannot prove which version workers loaded or which route handled a request.

## Compare and export

Run `infradna snapshots --profile staging` to find snapshot IDs. Replace `OLD` and `NEW` below with IDs from the same host, older first. Run these commands in a private directory outside the checkout. Exports need a new filename each time.

```sh
infradna diff OLD NEW
infradna export NEW --format json --output inventory.json
infradna export NEW --format markdown --output report.md
infradna visualize NEW --output architecture.mmd
infradna export NEW --format mermaid-full --output inventory.mmd
infradna reconstruct NEW --format compose --output compose.draft.yml
```

**Application** shows running containers, attached resources, Nginx routes and matching listeners. For a host without those workloads, the map falls back to active services and sockets. **Full inventory** includes stopped containers and other collected assets. Use its search and filters for a large host. Both maps are available as Mermaid exports.

A configured route describes what the readable Nginx files say. Dashed matches are inferences from local TCP endpoints or container names. They do not prove ownership, connectivity or traffic. Check the coverage notes for hidden process counts and skipped directives. InfraDNA reinterprets earlier snapshots in memory when opened. The archived database rows and previously downloaded files remain unchanged.

### Review a recovery draft

Compose includes only running Docker containers. Stopped containers retain their configured ports in inventory. Conflicting host bindings are omitted on all affected services with a warning. IPv4 and IPv6 bindings for the same port remain separate. Host services and Nginx configuration need a separate recovery plan.

Review drafts in isolation. Supply unresolved variables, host paths, registry access, external networks, volume backups, build settings, custom commands, health checks and permissions manually. Check bind addresses and access controls. No application data or secret values are recovered. The draft is never run automatically.

## Storage and cleanup

| Setting | Default | Purpose |
| --- | --- | --- |
| `INFRADNA_HOME` | `~/.infradna` | Private directory for `inventory.db` with profiles and snapshot history |
| `INFRADNA_LIMIT` | `1000` | Maximum snapshots across profiles. Writes stop at the limit. |
| `INFRADNA_KNOWN_HOSTS` | OpenSSH defaults | Optional path to a separate, verified host key file |

Use OS permissions to restrict the data directory and exports to your account. Inventories can reveal hostnames, resource names, paths, addresses and network relationships. Redaction cannot recognize every secret embedded in a name. Review files before sharing.

To free space, first export the record and verify the export. Only then run `infradna delete ID` with the specific snapshot ID. **Deletion is permanent.** Uninstalling with `python -m pip uninstall infradna` leaves your data and exports intact.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| `infradna` is missing | Activate the same environment used for installation. Check `python -m pip show infradna`. |
| Dashboard opens in read-only mode | Use the latest private link from the terminal. Check that you started the dashboard without `--read-only`. |
| Key picker does not open | The native dialog needs a desktop with tkinter. Use an SSH agent or register a verified host with the CLI instead. |
| SSH times out | Confirm the hostname, port, VPN or network route, and access from your machine to the instance. |
| SSH login fails | Confirm the image's login user, local key file permissions and agent state. Unlock encrypted keys in your SSH agent first. |
| A server fingerprint changed | Stop and check the host identity through an independent trusted source. Do not bypass the warning. |
| Some owners or routes are missing | Check **Overview** for coverage notes. The SSH account may lack access to process details or included Nginx files. |
| No services in a Compose draft | Check the Docker collector status and confirm that supported containers were running when you scanned. |

### When PowerShell works but Test & save fails

Use the same exact destination, port, SSH account and private key. InfraDNA uses OpenSSH in batch mode and skips personal SSH configuration. With a selected file it sets IdentitiesOnly=yes, while an ordinary ssh -i session can also use other identities. If the key requires a passphrase, unlock it locally in your agent. A failed login with a selected file triggers a local ssh-keygen readability check only. It discards the public key and never retries the server automatically.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success |
| `1` | Runtime or connection failure |
| `2` | Invalid arguments, missing IDs, existing output file or storage conflict |
| `3` | SSH authentication or host key verification failed |
| `4` | Incomplete discovery. Review the saved snapshot and its collector statuses. |

A partial result can still be useful. Missing assets and relationships from incomplete collectors may be unknown. Do not interpret a gap in coverage as proof that a service disappeared.

## Local API

The server listens on 127.0.0.1. All API calls, including GET and downloads, require the `X-InfraDNA-Token` header from the current private session link. Writes also require the matching `Origin` header and a writable session. Use a trusted workstation and never proxy the dashboard publicly. POSTs use application/json. Do not log the token. Errors contain code, message and request_id.

| Endpoint under /api/v1 | Action |
| --- | --- |
| GET /session | Check local Linux availability and whether this dashboard was started read-only. |
| GET /fleet | Latest activity by server, changes, scheduler state, active jobs and schedules. |
| GET /schedules, POST /schedules | List or enable a schedule, e.g. `{"profile":"staging","minutes":60}`. Optional `first_run` is a future Unix timestamp. |
| POST /schedules/{profile}/{action} | Use `pause`, `resume` or `remove` and an empty JSON object. |
| GET /alerts, POST /alerts/{seq}/read | List alerts or mark one read. Append `?through=true` to acknowledge up to that sequence. |
| GET /hosts, POST /hosts | List or register profiles with id, host, user and optional port. |
| POST /key-selection, POST /connections | Choose a local key, then verify and save a host using an optional selection handle. The dashboard sends preview_unknown=true to request a first-use fingerprint. Confirm the trusted fingerprint in a second request. Automatic EC2 verification requires explicit auto_ec2=true. |
| GET /snapshots, GET /snapshots/{id} | History and inventory. |
| GET /snapshots/{id}/graph | Nodes, edges, confidence and evidence. |
| GET /snapshots/{id}/export?format=markdown | Download json, markdown, mermaid, mermaid-full or compose. |
| GET /diff?from=OLD&to=NEW | Field-level comparison. |
| POST /scans | Start a saved profile or local Linux scan. Example body `{"profile":"staging","collectors":["system","network"]}`. Docker requires both the collector and `"docker":true`. |
| GET /scans/{id}, DELETE /scans/{id} | Poll or cancel a job. Canceled jobs do not write a new snapshot. Job history is in memory. |

## Install from source

Use the checkout from [Install and start](#install-and-start). To develop or run the synthetic demo, include the test dependencies as shown below.

**PowerShell**

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install ".[test]"
```

**Linux or macOS**

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install ".[test]"
```

You can now start the dashboard or [try the demo](#try-the-demo-without-a-server).

## Development and verification

Use the activated environment from the source installation. For frontend development install Node.js 22 and npm. Run these commands at the repository root with an empty `dist` directory.

```sh
npm ci --prefix dashboard
npm run build --prefix dashboard
ruff check src tests scripts
python -m pytest
python -m pip check
python -m build
python scripts/check_release.py
```

The release check compares the source archive and wheel against tracked files, checks for accidentally tracked ignored paths, and looks for recognizable credential and snapshot patterns. Review the staged diff and any screenshots manually too.

The dashboard build regenerates bundled assets and third-party notices. Install the rebuilt wheel before testing it. Run `python tests/browser.py` for a synthetic desktop and mobile walkthrough. The test stores screenshots in the ignored `.demo/` directory. Review them before copying any into `docs/`. It uses installed Chrome on Windows and Playwright Chromium elsewhere. On Linux install the test browser with `cd dashboard && npx playwright install --with-deps chromium`. Use a fresh shell at the project root for tests.

An optional regression test reads a private snapshot in memory. Set `INFRADNA_REGRESSION_FILE` to a file outside the repository or `INFRADNA_REGRESSION_ID` to a snapshot in your local database. Run `python -m pytest tests/test_recovery.py --tb=no` privately. Do not use a real snapshot in CI or attach it to an issue.

For a disposable, explicitly authorized Docker test daemon, build `docker build -t infradna-lab:local tests/ubuntu`. Set INFRADNA_TEST_CONTEXT to that daemon's Docker context and run `python tests/live_lab.py --authorized-test-daemon`. The fixture uses a temporary key pair, checks changed and unknown host-key rejection, validates Ubuntu 24.04 local and SSH collection, exercises the protected API, checks scoped Docker queries, verifies a proxy match to a loopback listener, checks a restart policy change, validates Compose without deployment and confirms that the stopped test container is excluded from recovery. It removes the test container, anonymous volume and network. The image remains available for reruns. No Docker socket is mounted inside the lab.

## Feedback and security

Open **Feedback** to prepare a bug report, feature request or general feedback. Review the draft on your own device. **Copy draft** copies only your text to the system clipboard, which may sync if your OS allows it. **Open GitHub issue** opens a blank public form with the selected template. Paste and submit only after checking for sensitive details. The dashboard does not send the draft, collect diagnostics or save a copy. Navigating away discards the draft.

[Report a bug](https://github.com/iamvineetupadhyay/InfraDNA/issues/new?template=bug_report.md) · [Suggest a feature](https://github.com/iamvineetupadhyay/InfraDNA/issues/new?template=feature_request.md)

Tell us what you expected, what happened and which version you used. Use fictional hostnames and sanitized examples. Keep credentials, private session links, inventories and real server screenshots out of public issues. For security concerns follow the [private reporting instructions](https://github.com/iamvineetupadhyay/InfraDNA/blob/main/SECURITY.md).

## License

InfraDNA is licensed under the [Apache License, Version 2.0](https://github.com/iamvineetupadhyay/InfraDNA/blob/main/LICENSE). See [third-party notices](https://github.com/iamvineetupadhyay/InfraDNA/blob/main/THIRD_PARTY_NOTICES.md) for the bundled dashboard dependencies.
