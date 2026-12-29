import React, { useEffect, useRef, useState } from "react";
import { request } from "./client";

const glyphs = {
  Servers: "M3 4h18v6H3z M3 14h18v6H3z M7 7h1 M7 17h1",
  Hosts: "M8 8v-6m8 6v-6M5 8h14v3a7 7 0 0 1-14 0zM12 18v4",
  Schedules: "M3 5h18v16H3z M8 3v4m8-4v4M3 10h18m-14 5h3m4 0h3",
  Alerts: "M4 17h16l-2-3V9a6 6 0 1 0-12 0v5z M10 20q2 3 4 0 M12 2v1",
  Feedback: "M3 4h18v13H9l-6 4z M7 9h10 M7 13h6",
  plus: "M12 5v14M5 12h14",
  search: "M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0 M15 15l6 6",
  clock: "M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0 M12 7v5l3 2",
  lock: "M5 10h14v11H5z M8 10V7a4 4 0 0 1 8 0v3 M12 14v3",
  forward: "M4 12h16m-6-6 6 6-6 6",
  back: "M20 12H4m6-6-6 6 6 6",
  changes: "M3 7h17l-4-4M21 17H4l4 4",
  failed: "M12 3 2 21h20zM12 9v4m0 4v.2",
  coverage: "M12 3 2 21h20zM12 9v4m0 4v.2",
  refresh: "M3 5v6h6M21 19v-6h-6M4 10a8 8 0 0 1 15-2M20 14a8 8 0 0 1-15 2",
};
export function Icon({ name, size = 18 }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d={glyphs[name]} />
    </svg>
  );
}
const time = (t) =>
  new Date(typeof t === "number" ? t * 1000 : t).toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "numeric",
    minute: "2-digit",
  });
const interval = (n) =>
  n === 60
    ? "Hourly"
    : n === 1440
      ? "Daily"
      : n === 10080
        ? "Weekly"
        : n % 1440 === 0
          ? "Every " + n / 1440 + " days"
          : n % 60 === 0
            ? "Every " + n / 60 + " hours"
            : "Every " + n + " min";
const summary = (e) =>
  e.kind === "failed"
    ? "Scan failed"
    : e.kind === "coverage"
      ? "Coverage changed"
      : e.kind === "changes"
        ? e.added +
          e.removed +
          e.changed +
          " " +
          (e.added + e.removed + e.changed === 1 ? "change" : "changes")
        : e.kind === "baseline"
          ? "Baseline"
          : e.uncertain
            ? "No confirmed changes"
            : "No changes";
export const defaultCollectors = [
  "system",
  "resources",
  "network",
  "services",
  "nginx",
];

export function Servers({
  rows,
  fleet,
  editable,
  open,
  scan,
  go,
  edit,
  inspect,
  act,
}) {
  const [q, search] = useState(""),
    [status, filter] = useState(""),
    [checked, select] = useState([]),
    [pending, busy] = useState(false),
    [message, notify] = useState("");
  const visible = rows.filter(
    (r) =>
      (!status || r.status === status) &&
      [r.id, r.host].some((v) =>
        v?.toLowerCase().includes(q.trim().toLowerCase()),
      ),
  );
  const chosen = visible.filter(
    (r) => r.canScan && !r.job && checked.includes(r.id),
  );
  async function batch() {
    busy(true);
    const results = await Promise.allSettled(
      chosen.map((r) => request("scans", "POST", { profile: r.id })),
    );
    const failed = results.filter((x) => x.status === "rejected").length;
    notify(
      chosen.length -
        failed +
        " scans submitted." +
        (failed
          ? " " + failed + " skipped. Check active scans and retry."
          : ""),
    );
    select([]);
    busy(false);
    await act();
  }
  return (
    <>
      <div className="titlebar row">
        <div className="grow">
          <h1>Servers</h1>
          <p>
            {rows.length} {rows.length === 1 ? "server" : "servers"} ·{" "}
            {fleet.schedules.filter((s) => s.enabled).length} scheduled ·{" "}
            {fleet.jobs.length} active
          </p>
        </div>
        {editable && (
          <button className="primary" onClick={() => go("Hosts")}>
            <Icon name="plus" />
            Add host
          </button>
        )}
      </div>
      {!rows.length ? (
        <section className="empty">
          <Icon name="Servers" size={38} />
          <h2>Connect your first Linux server</h2>
          <p>
            Use an SSH profile to collect a read-only snapshot. Your keys and
            inventory stay on this computer.
          </p>
          {editable && (
            <button onClick={() => go("Hosts")}>
              Set up SSH <Icon name="forward" />
            </button>
          )}
        </section>
      ) : (
        <section className="serverlist">
          <div className="toolbar row">
            <label className="search">
              <Icon name="search" />
              <input
                type="search"
                aria-label="Search servers"
                value={q}
                onChange={(e) => search(e.target.value)}
                placeholder="Search servers"
              />
            </label>
            <select
              aria-label="Filter status"
              value={status}
              onChange={(e) => filter(e.target.value)}
            >
              <option value="">All statuses</option>
              {[
                "Complete",
                "Partial",
                "Not scanned",
                "In progress",
                "Failed",
              ].map((n) => (
                <option key={n}>{n}</option>
              ))}
            </select>
            <button
              onClick={() => act()}
              aria-label="Refresh servers"
              title="Refresh servers"
            >
              <Icon name="refresh" />
            </button>
          </div>
          {chosen.length > 0 && (
            <div className="row batch">
              <span className="grow">
                {chosen.length} selected · Default collectors only, without
                Docker or sudo.
              </span>
              <button
                disabled={pending || chosen.length > 8}
                className="primary"
                onClick={batch}
              >
                Scan selected
              </button>
              <button onClick={() => select([])}>Clear</button>
            </div>
          )}
          {message && (
            <p className="batch" role="status">
              {message}
            </p>
          )}
          <div className="servergrid labels">
            <span>Server</span>
            <span>Latest scan</span>
            <span>Changes</span>
            <span>Next scan</span>
            <span>Actions</span>
          </div>
          {visible.map((r) => (
            <div key={r.id} className="servergrid server">
              <div className="identity">
                {editable && r.canScan && !r.job ? (
                  <input
                    type="checkbox"
                    aria-label={"Select " + r.id}
                    checked={checked.includes(r.id)}
                    disabled={
                      pending || (!checked.includes(r.id) && chosen.length >= 8)
                    }
                    onChange={(e) =>
                      select(
                        e.target.checked
                          ? [...checked, r.id]
                          : checked.filter((n) => n !== r.id),
                      )
                    }
                  />
                ) : (
                  <Icon name="Servers" />
                )}
                <div>
                  {r.snapshot ? (
                    <button
                      className="textlink hostname"
                      onClick={() => open(r.snapshot.snapshot_id)}
                    >
                      {r.id}
                    </button>
                  ) : (
                    <b>{r.id}</b>
                  )}
                  <small>
                    {r.host ||
                      (r.id === "local"
                        ? "This computer"
                        : r.id === "demo"
                          ? "Synthetic demo"
                          : "Saved history")}
                  </small>
                </div>
              </div>
              <div data-label="Latest scan">
                <span className={"state " + r.status.split(" ")[0]}>
                  {r.status}
                </span>
                <small>
                  {r.status === "In progress"
                    ? r.job.scheduled
                      ? "Scheduled"
                      : "Manual"
                    : r.status === "Failed"
                      ? time(r.last.created)
                      : r.snapshot
                        ? time(r.snapshot.captured_at_utc)
                        : "No snapshot yet"}
                </small>
              </div>
              <div data-label="Changes">
                {r.last?.baseline && r.last.kind !== "unchanged" ? (
                  <button className="textlink" onClick={() => inspect(r.last)}>
                    {summary(r.last)}
                  </button>
                ) : r.last ? (
                  summary(r.last)
                ) : (
                  "—"
                )}
              </div>
              <div data-label="Next scan">
                {r.plan ? (
                  <>
                    <span>
                      {r.plan.enabled ? time(r.plan.next_run) : "Paused"}
                    </span>
                    <small>{interval(r.plan.minutes)}</small>
                  </>
                ) : editable && r.canScan ? (
                  <button className="textlink" onClick={() => edit(r.id)}>
                    <Icon name="clock" size={15} />
                    Schedule
                  </button>
                ) : (
                  "—"
                )}
              </div>
              <div className="actions">
                {r.job ? (
                  editable ? (
                    <button onClick={() => act("scans/" + r.job.id, "DELETE")}>
                      Cancel
                    </button>
                  ) : (
                    r.job.status
                  )
                ) : editable && r.canScan ? (
                  <button onClick={() => scan(r.id)}>Scan</button>
                ) : r.snapshot ? (
                  <button onClick={() => open(r.snapshot.snapshot_id)}>
                    View
                  </button>
                ) : null}
              </div>
            </div>
          ))}
          {!visible.length && (
            <p className="batch">
              No matching servers. Try another name or status.
            </p>
          )}
        </section>
      )}
      <div className="row subtitle">
        <h2 className="grow">Recent alerts</h2>
        <button className="textlink" onClick={() => go("Alerts")}>
          View inbox <Icon name="forward" />
        </button>
      </div>
      <section className="feed">
        <Entries items={fleet.alerts.slice(0, 3)} inspect={inspect} />
      </section>
    </>
  );
}

function Entries({ items, inspect, act }) {
  return items.length ? (
    items.map((e) => (
      <article key={e.seq} className="row event">
        <div className={"eventicon " + e.kind}>
          <Icon name={e.kind} />
        </div>
        <div className="grow">
          <div className="subject">
            {!e.seen && <span className="unread" aria-label="Unread" />}
            {e.profile} · {summary(e)}
          </div>
          <small>
            {time(e.created)} · {e.scheduled ? "Scheduled" : "Manual"}
            {e.kind === "changes"
              ? " · " +
                e.added +
                " added, " +
                e.removed +
                " removed, " +
                e.changed +
                " changed"
              : ""}
            {e.uncertain ? " · " + e.uncertain + " unknown" : ""}
          </small>
          {e.kind === "failed" && (
            <small>
              Check access, reachability and snapshot storage, then retry.
            </small>
          )}
        </div>
        {e.snapshot && (
          <button className="textlink" onClick={() => inspect(e)}>
            {e.baseline ? "Review changes" : "View snapshot"}
          </button>
        )}
        {act && !e.seen && (
          <button onClick={() => act("alerts/" + e.seq + "/read")}>
            Mark read
          </button>
        )}
      </article>
    ))
  ) : (
    <p className="muted">
      No alerts to show. New changes and scan failures will appear here.
    </p>
  );
}

function Desktop() {
  const supported = "Notification" in window;
  const [on, set] = useState(
      () =>
        supported &&
        Notification.permission === "granted" &&
        sessionStorage.getItem("private-alerts") === "yes",
    ),
    [error, warn] = useState("");
  async function toggle() {
    try {
      if (!on && (await Notification.requestPermission()) !== "granted")
        throw Error();
      if (!on)
        new Notification("InfraDNA", {
          body: "Private notifications enabled.",
          tag: "infradna-check",
        });
      sessionStorage.setItem("private-alerts", on ? "no" : "yes");
      set(!on);
      warn("");
    } catch {
      warn(
        "Notifications unavailable. Check browser permissions or use the local inbox.",
      );
    }
  }
  return (
    <div className="row noticebar">
      <div className="grow">
        <b>Desktop notifications</b>
        <small>
          Only while this tab is open. No host or change details appear on
          screen.
        </small>
      </div>
      <button disabled={!supported} aria-pressed={on} onClick={toggle}>
        {!supported ? "Unavailable" : on ? "Turn off" : "Enable notifications"}
      </button>
      {error && <p role="alert">{error}</p>}
    </div>
  );
}

export function useNotifications(latest) {
  const previous = useRef();
  useEffect(() => {
    if (!latest) return;
    if (
      previous.current !== undefined &&
      latest.seq > previous.current &&
      !latest.seen
    ) {
      try {
        if (
          sessionStorage.getItem("private-alerts") === "yes" &&
          window.Notification?.permission === "granted"
        ) {
          new Notification("InfraDNA", {
            body: "A new alert is available in your local inbox.",
            tag: "infradna-inbox",
          });
        }
      } catch {
        /* The inbox always remains available. */
      }
    }
    previous.current = latest.seq;
  }, [latest?.seq]);
}

export function Alerts({ fleet, rows, act, inspect, editable }) {
  const [unread, filter] = useState(false),
    [profile, choose] = useState(""),
    [limit, more] = useState(30);
  const items = fleet.alerts.filter(
    (e) => (!unread || !e.seen) && (!profile || profile === e.profile),
  );
  return (
    <>
      <div className="row titlebar">
        <div className="grow">
          <h1>Alerts</h1>
          <p>Changes, coverage updates and failed scans on this computer.</p>
        </div>
        {editable && fleet.alerts.some((a) => !a.seen) && (
          <button
            onClick={() =>
              act("alerts/" + fleet.alerts[0].seq + "/read?through=true")
            }
          >
            Mark all read
          </button>
        )}
      </div>
      <Desktop />
      <section className="feed">
        <div className="row">
          <select
            value={profile}
            aria-label="Filter alerts by server"
            onChange={(e) => choose(e.target.value)}
          >
            <option value="">All servers</option>
            {rows.map((r) => (
              <option key={r.id}>{r.id}</option>
            ))}
          </select>
          <button aria-pressed={unread} onClick={() => filter(!unread)}>
            Unread only
          </button>
        </div>
        <Entries
          items={items.slice(0, limit)}
          act={editable ? act : null}
          inspect={inspect}
        />
        {items.length > limit && (
          <button onClick={() => more(limit + 30)}>Load more</button>
        )}
      </section>
    </>
  );
}
