# InfraDNA

## Platform

Web dashboard served on the operator's computer, backed by a Python CLI and SQLite. The same local web app works at desktop and mobile widths.

## People and jobs

Linux administrators and developers use InfraDNA to inspect hosts they administer, remotely over SSH or directly on Linux. They need one place to review all servers, latest scans, changes and next scan times, then inspect inventory, topology and recovery drafts for a single host.

## Operating constraints

Keep credentials, snapshots, schedules and change alerts local. Schedule scans only with explicit permission. Never schedule sudo. Treat incomplete coverage as uncertainty. Desktop notifications are optional and must not contain host details. Feedback is a deliberate user action with a chance to review before sharing. Preserve the open source Apache 2.0 distribution and support existing profile databases.

## Interface

Use plain English and precise labels for permission choices, collector evidence, unknown data and recovery limitations. Provide keyboard access and visible text for statuses.
