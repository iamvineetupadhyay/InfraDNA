import React, { useState } from "react";
import { Icon, defaultCollectors } from "./Fleet";
import { request } from "./client";

const label = (n) =>
  n === 60
    ? "Hourly"
    : n === 1440
      ? "Daily"
      : n === 10080
        ? "Weekly"
        : "Every " + n + " min";
const localMinute = (secs) => {
  const d = new Date(secs * 1000);
  return new Date(d - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
};
function Editor({ row, close, refresh }) {
  const { plan, id } = row;
  const [minutes, M] = useState(plan?.minutes || 1440),
    [start, S] = useState(
      plan?.enabled && plan.next_run * 1000 > Date.now() + 60000
        ? localMinute(plan.next_run)
        : "",
    ),
    [custom, C] = useState(!!plan && ![60, 1440, 10080].includes(plan.minutes)),
    [busy, B] = useState(false),
    [error, E] = useState("");
  async function submit(event) {
    event.preventDefault();
    const collectors = new FormData(event.currentTarget).getAll("collector");
    if (!collectors.length) return E("Select at least one collector.");
    const first = start ? new Date(start).getTime() / 1000 : null;
    if (
      start &&
      (!Number.isFinite(first) ||
        first <= Date.now() / 1000 ||
        localMinute(first) !== start)
    )
      return E("Choose a valid future time or clear the first run field.");
    B(true);
    E("");
    try {
      await request("schedules", "POST", {
        profile: id,
        minutes: Number(minutes),
        first_run: first,
        collectors,
        docker: collectors.includes("docker"),
      });
      await refresh();
      close();
    } catch (e) {
      E(e.message);
    } finally {
      B(false);
    }
  }
  return (
    <section className="editor">
      <form onSubmit={submit}>
        <h2>Schedule snapshots for {id}</h2>
        <div className="row fields">
          <label>
            Repeat
            <select
              value={custom ? "custom" : minutes}
              onChange={(e) => {
                C(e.target.value === "custom");
                M(e.target.value === "custom" ? 30 : Number(e.target.value));
                S("");
              }}
            >
              <option value="60">Hourly</option>
              <option value="1440">Daily</option>
              <option value="10080">Weekly</option>
              <option value="custom">Custom interval</option>
            </select>
          </label>
          {custom && (
            <label>
              Minutes (5–43,200)
              <input
                type="number"
                value={minutes}
                onChange={(e) => M(e.target.value)}
                min="5"
                max="43200"
                step="1"
                required
              />
            </label>
          )}
          <label>
            First run (local time, optional)
            <input
              type="datetime-local"
              value={start}
              onChange={(e) => S(e.target.value)}
            />
          </label>
        </div>
        <p className="muted">
          Leave the time blank to start after one interval. Daily and weekly
          schedules repeat every 24 hours or 7 days.
        </p>
        <fieldset>
          <legend>Read-only collectors</legend>
          <div className="row">
            {defaultCollectors.map((c) => (
              <label key={c}>
                <input
                  type="checkbox"
                  name="collector"
                  value={c}
                  defaultChecked={(
                    plan?.collectors || defaultCollectors
                  ).includes(c)}
                />{" "}
                {c}
              </label>
            ))}
          </div>
          <p>
            <label>
              <input
                type="checkbox"
                name="collector"
                value="docker"
                defaultChecked={plan?.docker || false}
              />{" "}
              Allow Docker access on every scheduled scan
            </label>
          </p>
          <small>
            Docker access is highly privileged. Only enable it with permission.
            Scheduled scans never use sudo.
          </small>
        </fieldset>
        {error && <p role="alert">{error}</p>}
        <div className="row">
          <button disabled={busy} className="primary">
            {busy ? "Saving…" : plan ? "Save and enable" : "Enable schedule"}
          </button>
          <button type="button" onClick={close} disabled={busy}>
            Cancel
          </button>
        </div>
      </form>
    </section>
  );
}

export function Schedules({
  rows,
  fleet,
  editable,
  editing,
  edit,
  act,
  go,
  refresh,
}) {
  const [remove, confirm] = useState("");
  const targets = rows.filter((r) => r.canScan || r.plan);
  const current = targets.find((r) => r.id === editing);
  return (
    <>
      <div className="titlebar">
        <h1>Schedules</h1>
        <p>Automatic snapshots for each server, stored locally.</p>
      </div>
      <div className="noticebar row">
        <Icon name="clock" size={22} />
        <div className="grow">
          <b>
            {fleet.scheduler === "on"
              ? "Scheduler running"
              : fleet.scheduler === "off"
                ? "Read-only session"
                : "Check schedule storage"}
          </b>
          <small>
            Keep this dashboard process running, or run{" "}
            <code>infradna scheduler</code> in a terminal. After downtime, only
            one missed run per server is collected.
          </small>
        </div>
      </div>
      {current && editable && (
        <Editor
          key={current.id}
          row={current}
          close={() => edit("")}
          refresh={refresh}
        />
      )}
      <section className="feed">
        {!targets.length && (
          <>
            <p>Add a server to set a schedule.</p>
            {editable && (
              <button onClick={() => go("Hosts")}>Manage hosts</button>
            )}
          </>
        )}
        {targets.map(({ id, plan, canScan }) => (
          <article className="row" key={id}>
            <div className="grow">
              <h3>{id}</h3>
              {plan ? (
                <>
                  <div>
                    {label(plan.minutes)} ·{" "}
                    {plan.enabled
                      ? "Next run " +
                        new Date(plan.next_run * 1000).toLocaleString()
                      : "Paused"}
                  </div>
                  <small>{plan.collectors.join(", ")}</small>
                </>
              ) : (
                <small>No schedule</small>
              )}
            </div>
            {editable &&
              (remove === id ? (
                <>
                  <span>Remove this schedule? Snapshots stay saved.</span>
                  <button
                    onClick={() => {
                      act("schedules/" + id + "/remove");
                      confirm("");
                    }}
                  >
                    Confirm removal
                  </button>
                  <button onClick={() => confirm("")}>Keep</button>
                </>
              ) : (
                <>
                  {plan && (
                    <button
                      onClick={() => {
                        edit("");
                        act(
                          "schedules/" +
                            id +
                            (plan.enabled ? "/pause" : "/resume"),
                        );
                      }}
                    >
                      {plan.enabled ? "Pause" : "Resume"}
                    </button>
                  )}
                  {canScan && (
                    <button
                      disabled={editing === id}
                      onClick={() => {
                        edit(id);
                        window.scrollTo(0, 0);
                      }}
                    >
                      {plan ? "Edit schedule" : "Set schedule"}
                    </button>
                  )}
                  {plan && (
                    <button
                      onClick={() => {
                        edit("");
                        confirm(id);
                      }}
                    >
                      Remove
                    </button>
                  )}
                </>
              ))}
          </article>
        ))}
      </section>
    </>
  );
}

const repo = "https://github.com/iamvineetupadhyay/InfraDNA";
const categories = {
  "Bug report": "bug_report.md",
  "Feature request": "feature_request.md",
  "General feedback": "",
};
export function Feedback() {
  const [kind, K] = useState("Bug report"),
    [title, T] = useState(""),
    [message, M] = useState(""),
    [preview, P] = useState(false),
    [status, S] = useState("");
  const body = kind + " · " + title.trim() + "\n\n" + message.trim();
  const sensitive =
    /-----BEGIN |#session=|\b(?:AKIA|ASIA)[A-Z0-9]{16}|github_pat_|gh[pousr]_|\b(?:password|token|secret|api[_-]?key)\s*[:=]|\.pem\b|\b(?:\d{1,3}\.){3}\d{1,3}\b|\bssh-(?:rsa|ed25519)\s|\/home\/|[a-z]:\\Users\\/i.test(
      body,
    );
  async function copy() {
    try {
      await navigator.clipboard.writeText(body);
      S("Copied. Paste the draft into GitHub and review it before posting.");
    } catch {
      S("Select the preview text and copy it manually.");
    }
  }
  return (
    <>
      <div className="titlebar">
        <h1>Feedback</h1>
        <p>Share an idea or report a problem with InfraDNA.</p>
      </div>
      <section className="feedback">
        <h2>{preview ? "Review your draft" : "Write a local draft"}</h2>
        <p>
          Only the text you type is included. No inventory, logs or credentials
          are attached. GitHub issues are public.
        </p>
        {preview ? (
          <>
            <pre>{body}</pre>
            <div className="row">
              <button className="primary" onClick={copy}>
                Copy draft
              </button>
              <a
                target="_blank"
                rel="noreferrer noopener"
                href={
                  repo +
                  "/issues/new" +
                  (categories[kind] ? "?template=" + categories[kind] : "")
                }
              >
                Open GitHub issue <Icon name="forward" size={15} />
              </a>
              <button
                onClick={() => {
                  P(false);
                  S("");
                }}
              >
                Edit draft
              </button>
            </div>
            <p role="status">
              {status ||
                "Copy the draft, then open GitHub to paste and submit it yourself."}
            </p>
          </>
        ) : (
          <form
            autoComplete="off"
            spellCheck={false}
            onSubmit={(e) => {
              e.preventDefault();
              if (!sensitive && title.trim() && message.trim()) P(true);
            }}
          >
            <label>
              Category
              <select value={kind} onChange={(e) => K(e.target.value)}>
                {Object.keys(categories).map((name) => (
                  <option key={name}>{name}</option>
                ))}
              </select>
            </label>
            <label>
              Title
              <input
                required
                value={title}
                maxLength="120"
                onChange={(e) => T(e.target.value)}
                placeholder="Summarize your feedback"
              />
            </label>
            <label>
              Details
              <textarea
                required
                value={message}
                maxLength="3000"
                onChange={(e) => M(e.target.value)}
                rows="6"
                placeholder="Use fictional examples. Leave out private hostnames, paths, keys and logs."
              />
            </label>
            {sensitive && (
              <p role="alert">
                This draft may contain private information. Remove addresses,
                keys and sensitive values before continuing.
              </p>
            )}
            <button
              disabled={sensitive || !title.trim() || !message.trim()}
              className="primary"
            >
              Review draft
            </button>
          </form>
        )}
        <hr />
        <small>
          For a security concern, use the{" "}
          <a
            target="_blank"
            rel="noreferrer noopener"
            href={repo + "/security/policy"}
          >
            private reporting instructions
          </a>
          .
        </small>
      </section>
    </>
  );
}
