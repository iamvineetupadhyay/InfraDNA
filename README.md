# InfraDNA 0.1.5

Linux inventory, snapshot history and recovery drafts for servers you administer. Run from Python 3.12+ on Linux, macOS or Windows. Local scans require Linux. Remote scans require an OpenSSH client and an authorized account. No remote agent, automatic sudo, telemetry, deployment or backup.

[Watch a short synthetic demo](https://github.com/iamvineetupadhyay/InfraDNA/blob/main/docs/demo.webm) · [Overview](https://github.com/iamvineetupadhyay/InfraDNA/blob/main/docs/overview.png) · [Topology](https://github.com/iamvineetupadhyay/InfraDNA/blob/main/docs/map.png) · [Changes](https://github.com/iamvineetupadhyay/InfraDNA/blob/main/docs/changes.png)

## Start here

Install from PyPI using Python 3.12+ inside a virtual environment (or with `pipx`). The dashboard is already bundled, so no Node installation is needed to run it.

```sh
python -m pip install infradna
infradna dashboard
```

From a source checkout, use a virtual environment:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python -m pip install .
.\.venv\Scripts\infradna dashboard
```

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install .
infradna dashboard
```

To install the release wheel instead, run `python -m pip install dist/infradna-0.1.5-py3-none-any.whl`. Examples below assume an activated environment. In Windows PowerShell run `.\.venv\Scripts\Activate.ps1` or call the executables directly.

Open the **private link printed in the terminal** to enable host registration and scans. The page removes its token from the address bar and keeps it in tab session storage. Keep the link private. In Hosts, fill in the SSH profile, select the key and click Test & save. Select Scan, review collector permissions and start. Watch progress or cancel. The completed snapshot opens automatically. Use the snapshot selector, inspect a node or edge on the map, compare an older capture in Changes, then download an export.

In a fresh browser session the plain address http://127.0.0.1:9090/ is read-only. Use `infradna dashboard --read-only` to disable changes on the server. Ctrl+C stops the server. A new process creates a new token. If port 9090 is busy, select another with `--port 9091`.

### Try without a server

From the checkout, run these commands in a separate PowerShell window. The two synthetic snapshots change a web image and published port. No network discovery runs.

```powershell
.\.venv\Scripts\python -m pip install ".[test]"
.\.venv\Scripts\python tests/demo.py
$env:INFRADNA_HOME="$PWD\.demo"
.\.venv\Scripts\infradna dashboard --read-only --port 9091
```

On Unix use `python -m pip install ".[test]"`, `python tests/demo.py` and `INFRADNA_HOME="$PWD/.demo" infradna dashboard --read-only --port 9091`. Close the demo terminal when done to keep live profiles separate.

## Connect an EC2 instance from the dashboard

1. Open Hosts. Enter the instance IP address or EC2 DNS name and use the account for your image (typically ubuntu or ec2-user).
2. Select **Choose PEM or SSH key** and pick the private key in the native desktop window. This requires tkinter on the computer running the dashboard. Alternatively use an SSH agent or default SSH identities. Never paste a private key into a form.
3. Click **Test & save**. No AWS account access or CLI setup is required. A saved host key or trusted OpenSSH known_hosts entry works automatically. For a new server, InfraDNA displays the ED25519 fingerprint before attempting login. Compare it with a trusted source such as the administrator or instance system log, then click **Fingerprint matches · connect**. A different key stops the connection.
   - Optional EC2 verification is under **Advanced settings** and defaults to off. If enabled for an unknown host, it looks up the address using the configured AWS CLI v2 account and region. This requires ec2:DescribeInstances and ec2:GetConsoleOutput. InfraDNA checks the host key against the boot log in memory.
   - The profile name defaults to the address with a host- prefix. Set a custom name, port or independent fingerprint under **Advanced settings**.
   - If the instance cannot be identified, the boot log lacks a unique ED25519 entry or AWS is unavailable, verify independently using [AWS's host fingerprint instructions](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/connection-prereqs-general.html). Never approve a mismatched host key. No automatic trust on first use.
4. InfraDNA runs hostname over SSH and saves the profile only after login succeeds. The browser receives a basename and temporary selection reference. The private key stays local and only the file path is stored. Keep that file in place. Use **Change key** to replace the local reference for an existing profile.
5. Choose Scan and review the collectors. Allow the SSH port from your own network and ensure a route exists. Each user runs a local dashboard with their own authorized SSH credentials.

### When PowerShell works but Test & save fails

Use the same exact destination, port, SSH account and private key. InfraDNA uses OpenSSH in batch mode and skips personal SSH configuration. With a selected file it sets IdentitiesOnly=yes, while an ordinary ssh -i session can also use other identities. If the key requires a passphrase, unlock it locally in your agent. A failed login with a selected file triggers a local ssh-keygen readability check only. It discards the public key and never retries the server automatically.

## Capture real inventory

For CLI registration, verify the server fingerprint independently and establish its trusted entry in known_hosts before scanning. A changed or unknown host key is rejected. Use a least-privileged account. Unlock encrypted SSH keys in an agent. Use `--key PATH` for a specific local identity file or omit it for the agent and default identities. The browser cannot submit arbitrary key paths or upload key files. SSH uses direct addresses and public-key authentication in batch mode. It ignores SSH config files and disables forwarding. A VPN or direct network route is required. Set INFRADNA_KNOWN_HOSTS to use a separate verified file for testing.

```sh
infradna host add staging --host staging.example.org --user inventory --port 22
infradna host list
infradna scan --profile staging
infradna snapshots --profile staging
infradna scan --profile staging --profile qa --parallel 2 --json
infradna scan --local --collectors system,resources,network,services,nginx
```

Register both profiles before the multi-host example. The CLI and dashboard each default to one target at a time, configurable up to four with `--parallel`. The dashboard admits up to eight active or queued jobs. Timeouts default to 10 seconds per command and 60 seconds total. Use `--timeout` and `--total` to adjust. Each stdout and stderr stream is capped at 2 MiB. A transient SSH connection failure gets one retry. Authorization failures stop immediately. JSON mode writes one snapshot per line to stdout.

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

Exit codes are 0 for success, 1 for runtime or connection failures, 2 for invalid arguments or storage conflicts, 3 for SSH authentication or key verification failure and 4 for incomplete discovery. A partial result is usable. Review all collector statuses. Missing data from incomplete collectors and their dependent edges is unknown. Stable identifiers are scoped to the profile and use Compose project, service and replica when available. Treat each profile as one machine. Use a new profile ID for a replacement host.

## Compare, export and retain

Replace OLD and NEW with IDs returned by scans on the same host. Exports use new filenames and never overwrite existing files.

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

Compose includes only running Docker containers. Stopped containers retain their configured ports in inventory. Conflicting host bindings are omitted on all affected services with a warning. IPv4 and IPv6 bindings for the same port remain separate. Host services and Nginx configuration need a separate recovery plan.

Review drafts in isolation. Supply unresolved variables, host paths, registry access, external networks, volume backups, build settings, custom commands, health checks and permissions manually. Check bind addresses and access controls. No application data or secret values are recovered. The draft is never run automatically.

SQLite lives under ~/.infradna or INFRADNA_HOME. Use a private directory and restrict the directory, exports and downloaded files with OS permissions, especially Windows ACLs. The snapshot limit is 1000 by default. Set INFRADNA_LIMIT to change it. Writes stop at the limit. Export first and then use `infradna delete ID` for permanent record removal. Profiles store key paths only. Hostnames, resource names, filesystem paths and topology can be sensitive. Redaction cannot recognize every unusual secret embedded in resource names. Review exports before sharing.

### Local API

The server listens on 127.0.0.1. Reads are available to local processes. Use a trusted workstation and never proxy the dashboard publicly. Every write requires a matching Origin header and X-InfraDNA-Token from the private link. POSTs use application/json. Do not log the token. Errors contain code, message and request_id.

| Endpoint under /api/v1 | Action |
| --- | --- |
| GET /hosts, POST /hosts | List or register profiles with id, host, user and optional port. |
| POST /key-selection, POST /connections | Choose a local key, then verify and save a host using an optional selection handle. The dashboard sends preview_unknown=true to request a first-use fingerprint. Confirm the trusted fingerprint in a second request. Automatic EC2 verification requires explicit auto_ec2=true. |
| GET /snapshots, GET /snapshots/{id} | History and inventory. |
| GET /snapshots/{id}/graph | Nodes, edges, confidence and evidence. |
| GET /snapshots/{id}/export?format=markdown | Download json, markdown, mermaid, mermaid-full or compose. |
| GET /diff?from=OLD&to=NEW | Field-level comparison. |
| POST /scans | Start a saved profile or local Linux scan. Example body `{"profile":"staging","collectors":["system","network"]}`. Docker requires both the collector and `"docker":true`. |
| GET /scans/{id}, DELETE /scans/{id} | Poll or cancel a job. Canceled jobs do not write a new snapshot. Job history is in memory. |

## Development and verification

```sh
python -m pip install ".[test]"
npm ci --prefix dashboard
npm run build --prefix dashboard
ruff check src tests
python -m pytest
python -m build
python -m pip check
```

The dashboard build regenerates bundled assets and third-party notices. Install the rebuilt wheel before testing it. Run `python tests/browser.py` for a synthetic desktop and mobile walkthrough. It uses installed Chrome on Windows and Playwright Chromium elsewhere. On Linux install the test browser with `cd dashboard && npx playwright install --with-deps chromium`. Use a fresh shell at the project root for tests.

The optional private regression test uses the original 269-asset case. Set `INFRADNA_REGRESSION_FILE` to its local JSON file, or set `INFRADNA_REGRESSION_ID` to read just that snapshot from the local archive in read-only mode. Optionally set `INFRADNA_CHECK_COMPOSE=1` to validate the draft with Docker Compose. Run `python -m pytest tests/test_recovery.py --tb=no` to keep private values out of failure reports. The test uses an in-memory database. Keep real inventories outside the project.

For a disposable, explicitly authorized Docker test daemon, build `docker build -t infradna-lab:local tests/ubuntu`. Set INFRADNA_TEST_CONTEXT to that daemon's Docker context and run `python tests/live_lab.py --authorized-test-daemon`. The fixture uses a temporary key pair, checks changed and unknown host-key rejection, validates Ubuntu 24.04 local and SSH collection, exercises the protected API, checks scoped Docker queries, verifies a proxy match to a loopback listener, checks a restart policy change, validates Compose without deployment and confirms that the stopped test container is excluded from recovery. It removes the test container, anonymous volume and network. The image remains available for reruns. No Docker socket is mounted inside the lab.

Uninstall with `python -m pip uninstall infradna`. Stored snapshots, demo data, profiles and exports remain under your control.

## License

InfraDNA is licensed under the [Apache License, Version 2.0](https://github.com/iamvineetupadhyay/InfraDNA/blob/main/LICENSE). See [third-party notices](https://github.com/iamvineetupadhyay/InfraDNA/blob/main/THIRD_PARTY_NOTICES.md) for the bundled dashboard dependencies.
