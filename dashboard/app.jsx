import React, { useEffect, useState, useRef } from "react";
import { createRoot } from "react-dom/client";
import Topology, { Details, Filter } from "./Map";
import { Hosts, Scan } from "./Hosts";
import { Servers, Alerts, Icon, useNotifications } from "./Fleet";
import { Schedules, Feedback } from "./Settings";
import { request, download, stamp, writable, complete } from "./client";
import "./style.css";

const status = (v) => <b className={v === "success" ? "" : "warn"}>{v}</b>;
const count = (items, name) =>
  `${items?.length ?? 0} ${name}${items?.length === 1 ? "" : "s"}`;
function Workloads({ s }) {
  const all = Object.values(s.assets).filter((a) => a.type === "container");
  if (!all.length)
    return s.collector_status.docker ? (
      <p>No containers discovered. Check Docker coverage.</p>
    ) : null;
  const active = all.filter((a) => a.attributes.state === "running");
  return (
    <div className="workloads">
      <h3>Docker workloads</h3>
      <p>
        {active.length} running · {all.length - active.length} not running
      </p>
      {active.map((a) => (
        <article key={a.name}>
          <b>{a.name}</b> · {a.attributes.image}
          <br />
          <small>
            {count(a.attributes.ports, "published binding")} ·{" "}
            {count(a.attributes.mounts, "mount")} ·{" "}
            {a.attributes.digest ? "Image digest recorded" : "Verify image tag"}
          </small>
        </article>
      ))}
      {active.length < all.length && (
        <details>
          <summary>
            Excluded from Compose recovery ({all.length - active.length})
          </summary>
          {all
            .filter((a) => a.attributes.state !== "running")
            .map((a) => (
              <p key={a.name}>
                {a.name} · {a.attributes.state || "unknown state"}
              </p>
            ))}
        </details>
      )}
    </div>
  );
}
function Discovery({ s }) {
  const entries = Object.entries(s.assets);
  const ports = entries
    .filter(([, a]) => a.type === "socket")
    .sort(([, a], [, b]) => a.attributes.port - b.attributes.port);
  const routes = entries.filter(([, a]) => a.type === "proxy");
  const known = ports.filter(
    ([, a]) => a.attributes.processes?.length && !a.attributes.partial_owners,
  ).length;
  const targets = new Map();
  for (const e of s.relationships) {
    if (e.kind !== "forwards") continue;
    if (!targets.has(e.source_id)) targets.set(e.source_id, []);
    targets.get(e.source_id).push(s.assets[e.target_id].name);
  }
  return (
    <>
      {ports.length > 0 && (
        <details className="discovery">
          <summary>
            Listening ports · {known} of {ports.length} with process names
          </summary>
          <p>
            A service unit shows the socket’s systemd group. Process names come
            from direct socket evidence.
          </p>
          <div className="scroll">
            <table>
              <thead>
                <tr>
                  <th>Listener</th>
                  <th>Process</th>
                  <th>Source</th>
                  <th>Service unit</th>
                </tr>
              </thead>
              <tbody>
                {ports.map(([id, { name, attributes: d }]) => (
                  <tr key={id}>
                    <td>{name}</td>
                    <td>
                      {d.processes?.join(", ") || "Unknown"}
                      {d.partial_owners && " (partial)"}
                    </td>
                    <td>
                      {d.owner_sources?.join(", ") ||
                        (d.processes?.length ? "ss" : "—")}
                    </td>
                    <td>{d.service_units?.join(", ") || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </details>
      )}
      {routes.length > 0 && (
        <details className="discovery">
          <summary>Nginx routes · {routes.length} configured</summary>
          <p>
            Routes reflect readable configuration files. A running Nginx
            instance may use an earlier configuration.
          </p>
          <div className="scroll">
            <table>
              <thead>
                <tr>
                  <th>Server</th>
                  <th>Listen</th>
                  <th>Location</th>
                  <th>Directives</th>
                  <th>Backend</th>
                </tr>
              </thead>
              <tbody>
                {routes.map(([id, { attributes: d }]) => (
                  <tr key={id}>
                    <td>{d.server_name}</td>
                    <td>{d.listen?.join(", ") || "—"}</td>
                    <td>{d.location}</td>
                    <td>
                      {d.directives?.join(", ") ||
                        (targets.has(id) ? "proxy_pass" : "—")}
                    </td>
                    <td>
                      {[
                        ...(targets.get(id) || []),
                        ...(d.unresolved ? ["Unresolved"] : []),
                      ].join(", ") || "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </details>
      )}
    </>
  );
}
function Overview({ s, go }) {
  const assets = Object.values(s.assets),
    host = assets.find((a) => a.type === "host"),
    hw = assets.find((a) => a.type === "resources");
  const counts = Object.entries(
    assets.reduce(
      (obj, a) => ({ ...obj, [a.type]: (obj[a.type] || 0) + 1 }),
      {},
    ),
  );
  return (
    <section>
      <div className="row">
        <h2 className="grow">{host?.name || s.host_id}</h2>
        <button onClick={() => go("Infrastructure map")}>View map</button>
      </div>
      <p>
        {[
          host?.attributes.os,
          host?.attributes.kernel && "Kernel " + host.attributes.kernel,
          hw && hw.attributes.cpu_count + " CPUs",
          hw && (hw.attributes.memory_kib / 1048576).toFixed(1) + " GiB RAM",
          s.observations?.uptime_seconds != null &&
            "Uptime " + Math.floor(s.observations.uptime_seconds / 3600) + " h",
        ]
          .filter(Boolean)
          .join(" · ")}
      </p>
      <p>
        {assets.length} assets · {s.relationships.length} relationships
      </p>
      <Discovery s={s} />
      <Workloads s={s} />
      <div className="split">
        <div>
          <h3>Collector results</h3>
          {Object.entries(s.collector_status).map(([k, v]) => (
            <article key={k} className="row">
              <span className="grow">{k}</span>
              {status(v)}
            </article>
          ))}
          {s.findings?.length > 0 && (
            <>
              <h3>Coverage and recovery notes</h3>
              {s.findings.map((f, i) => (
                <p key={i}>{f.summary}</p>
              ))}
            </>
          )}
        </div>
        <div>
          <h3>Inventory by type</h3>
          {counts.length === 0 && (
            <p>No assets discovered. Review collector results.</p>
          )}
          {counts.map(([k, n]) => (
            <article className="row" key={k}>
              <span className="grow">{k}</span>
              <b>{n}</b>
            </article>
          ))}
        </div>
      </div>
      <small>
        Only selected collectors are included. Socket presence alone cannot
        establish internet access.
      </small>
    </section>
  );
}
function Inventory({ s }) {
  const [q, Q] = useState(""),
    [type, T] = useState(""),
    [limit, L] = useState(100);
  const found = Object.entries(s.assets).filter(
    ([, a]) =>
      (!type || type === a.type) &&
      JSON.stringify(a).toLowerCase().includes(q.toLowerCase()),
  );
  return (
    <section>
      <div className="row">
        <h2 className="grow">Inventory · {found.length}</h2>
        <input
          type="search"
          placeholder="Search inventory"
          aria-label="Search inventory"
          value={q}
          onChange={(e) => Q(e.target.value)}
        />
        <Filter assets={s.assets} type={type} pick={T} />
      </div>
      {!found.length && <p>No assets match this filter.</p>}
      {found.slice(0, limit).map(([id, a]) => (
        <article key={id}>
          <details>
            <summary>
              {a.name} ·{" "}
              <small>
                {a.type} / {a.collector}{" "}
                {a.attributes.state && " · " + a.attributes.state}
              </small>
            </summary>
            <Details asset={a} />
            <small>{id}</small>
          </details>
        </article>
      ))}
      {limit < found.length && (
        <button onClick={() => L(limit + 100)}>Show more</button>
      )}
    </section>
  );
}
function Changes({ s, list, baseline }) {
  const others = list.filter(
    (v) => v.host_id === s.host_id && v.snapshot_id !== s.snapshot_id,
  );
  const [base, B] = useState(
      baseline ||
        others.find((x) => x.captured_at_utc < s.captured_at_utc)
          ?.snapshot_id ||
        "",
    ),
    [changes, C] = useState(),
    [error, E] = useState(""),
    [filter, F] = useState(""),
    [limit, L] = useState(100);
  useEffect(() => {
    let active = true;
    C(null);
    E("");
    F("");
    if (base)
      request("diff?from=" + base + "&to=" + s.snapshot_id)
        .then((v) => active && C(v))
        .catch((e) => active && E(e.message));
    return () => {
      active = false;
    };
  }, [base, s]);
  const items = changes?.filter((c) => !filter || filter === c.operation) || [];
  return (
    <section>
      <h2>Changes</h2>
      {!others.length ? (
        "Capture another snapshot of this host to compare."
      ) : (
        <div className="row">
          <label>
            From{" "}
            <select
              aria-label="Baseline"
              value={base}
              onChange={(e) => B(e.target.value)}
            >
              <option value="">Select baseline</option>
              {others.map((v) => (
                <option key={v.snapshot_id} value={v.snapshot_id}>
                  {stamp(v)}
                </option>
              ))}
            </select>
          </label>
          <span>to {stamp(s)}</span>
        </div>
      )}
      {error && <p role="alert">{error}</p>}
      {changes?.length === 0 && <p>No material changes.</p>}
      {changes?.length > 0 && (
        <>
          <p>Unknown means at least one scan lacks coverage.</p>
          <div className="row">
            {["", "added", "changed", "removed", "unknown"].map((k) => (
              <button key={k} aria-pressed={filter === k} onClick={() => F(k)}>
                {k || "All"} ·{" "}
                {changes.filter((c) => !k || k === c.operation).length}
              </button>
            ))}
          </div>
        </>
      )}
      {items.slice(0, limit).map((v, i) => (
        <article key={i}>
          <b>{v.operation}</b> {v.asset_id} {v.field_path}
          <pre>
            {JSON.stringify(v.before)} → {JSON.stringify(v.after)}
          </pre>
        </article>
      ))}
      {items.length > limit && (
        <button onClick={() => L(limit + 100)}>Show more</button>
      )}
    </section>
  );
}
const detailPages = [
  "Overview",
  "Infrastructure map",
  "Inventory",
  "Snapshots",
  "Changes",
  "Exports",
];
function App() {
  const [list, L] = useState([]),
    [hosts, H] = useState([]),
    [session, M] = useState(),
    [id, I] = useState(""),
    [s, S] = useState(),
    [page, P] = useState("Servers"),
    [error, E] = useState(""),
    [target, T] = useState(""),
    [editing, edit] = useState(""),
    [baseline, B] = useState(""),
    [fleet, F] = useState({ alerts: [], latest: {}, schedules: [], jobs: [] });
  const revision = useRef(null),
    fetching = useRef(0);
  async function refresh(force = true) {
    const seq = ++fetching.current;
    const state = await request("fleet");
    const next = JSON.stringify([
      state.revision,
      Object.values(state.latest).map((x) => x.seq),
    ]);
    if (force || revision.current !== next) {
      const [m, h, l] = await Promise.all(
        ["session", "hosts", "snapshots"].map((p) => request(p)),
      );
      if (seq !== fetching.current) return;
      M(m);
      H(h);
      L(l);
      revision.current = next;
      I((prev) =>
        l.some((v) => v.snapshot_id === prev) ? prev : l[0]?.snapshot_id || "",
      );
    }
    if (seq === fetching.current) F(state);
  }
  useEffect(() => {
    let timer,
      live = true;
    async function poll() {
      try {
        await refresh(false);
        if (live) timer = setTimeout(poll, 5000);
      } catch (e) {
        if (live) {
          M(null);
          E(e.message);
        }
      }
    }
    poll();
    return () => {
      live = false;
      clearTimeout(timer);
    };
  }, []);
  useNotifications(session ? fleet.alerts[0] || { seq: 0, seen: true } : null);
  const detail = detailPages.includes(page);
  useEffect(() => {
    let active = true;
    S(null);
    if (id && detail)
      request("snapshots/" + id)
        .then((v) => active && S(v))
        .catch((e) => active && E(e.message));
    return () => {
      active = false;
    };
  }, [id, detail]);
  const editable = !!session && writable && !session.read_only;
  async function act(path, method = "POST") {
    E("");
    try {
      if (path) await request(path, method, method === "POST" ? {} : undefined);
      await refresh();
    } catch (e) {
      E(e.message);
    }
  }
  function go(p) {
    T("");
    edit("");
    P(p);
    E("");
    B("");
    window.scrollTo(0, 0);
  }
  function open(key) {
    I(key);
    go("Overview");
  }
  function inspect(row) {
    I(row.snapshot);
    go(row.baseline ? "Changes" : "Overview");
    B(row.baseline || "");
  }
  function scan(name) {
    T(name);
    E("");
    window.scrollTo(0, 0);
  }
  async function done(key) {
    try {
      await refresh();
      open(key);
    } catch (e) {
      E(e.message);
    }
  }
  function plan(name) {
    go("Schedules");
    edit(name);
  }
  const selected = s && s.snapshot_id === id;
  const targets = session?.local ? [{ id: "local" }, ...hosts] : hosts;
  const rows = Array.from(
    new Set([
      ...targets.map((r) => r.id),
      ...list.map((r) => r.host_id),
      ...fleet.schedules.map((r) => r.profile),
    ]),
    (name) => {
      const profile = targets.find((r) => r.id === name);
      const snapshot = list.find((r) => r.host_id === name);
      const job = fleet.jobs.find((j) => j.profile === name);
      const last = Object.hasOwn(fleet.latest, name)
        ? fleet.latest[name]
        : null;
      const status = job
        ? "In progress"
        : last?.kind === "failed"
          ? "Failed"
          : !snapshot
            ? "Not scanned"
            : complete(snapshot)
              ? "Complete"
              : "Partial";
      return {
        id: name,
        host: profile?.host,
        canScan: !!profile,
        plan: fleet.schedules.find((p) => p.profile === name),
        job,
        snapshot,
        last,
        status,
      };
    },
  );
  const current = selected && rows.find((r) => r.id === s.host_id);
  const unseen = fleet.alerts.filter((r) => !r.seen).length;
  if (!session)
    return (
      <main className="gate">
        <section>
          <Icon name="lock" size={30} />
          <h1>InfraDNA</h1>
          <p role={error ? "alert" : "status"}>
            {error || "Opening local inventory…"}
          </p>
          {error && <button onClick={() => location.reload()}>Retry</button>}
        </section>
      </main>
    );
  return (
    <div className="shell">
      <header className="rail">
        <button
          className="brand"
          onClick={() => go("Servers")}
          aria-label="InfraDNA home"
        >
          <svg
            width="30"
            height="30"
            viewBox="0 0 30 30"
            fill="none"
            stroke="#8de6bd"
            strokeWidth="3"
            strokeLinecap="round"
            aria-hidden="true"
          >
            <path d="M4 3C4 15 26 15 26 27M26 3C26 15 4 15 4 27M6 7H24M6 23H24" />
          </svg>
          InfraDNA
        </button>
        <nav aria-label="Workspace">
          {["Servers", "Hosts", "Schedules", "Alerts", "Feedback"].map((p) => (
            <button
              key={p}
              aria-label={p}
              aria-current={
                page === p || (p === "Servers" && detail) ? "page" : undefined
              }
              onClick={() => go(p)}
            >
              <Icon name={p} />
              {p}
              {p === "Alerts" && unseen > 0 && (
                <span className="badge">{unseen}</span>
              )}
            </button>
          ))}
        </nav>
        <div className="localnote">
          <Icon name="lock" size={16} />
          <span>{editable ? "Local session" : "Read only"}</span>
          <small>v0.2.0</small>
        </div>
      </header>
      <main>
        {error && (
          <p role="alert">
            {error} <button onClick={() => act()}>Retry</button>
          </p>
        )}
        {fleet.scheduler === "error" && (
          <p role="alert">
            Schedules are unavailable. Check local storage and permissions.
          </p>
        )}
        {!editable && (
          <p className="notice">
            Read-only session. Scans and schedule changes are disabled.
          </p>
        )}
        {target ? (
          <Scan
            key={target}
            target={target}
            done={done}
            close={() => {
              T("");
              act();
            }}
          />
        ) : (
          <>
            {page === "Servers" && (
              <Servers
                {...{ rows, fleet, editable, open, scan, go, inspect, act }}
                edit={plan}
              />
            )}
            {page === "Alerts" && (
              <Alerts {...{ fleet, rows, editable, inspect, act }} />
            )}
            {page === "Schedules" && (
              <Schedules
                {...{ fleet, rows, editable, edit, editing, act, go, refresh }}
              />
            )}
            {page === "Feedback" && <Feedback />}
            {page === "Hosts" && (
              <>
                <div className="titlebar">
                  <h1>Hosts</h1>
                  <p>Manage SSH connections and start a scan.</p>
                </div>
                <Hosts
                  {...{ hosts, list, editable, session, refresh, open, scan }}
                />
              </>
            )}
            {detail && (
              <>
                <button className="textlink back" onClick={() => go("Servers")}>
                  <Icon name="back" size={16} />
                  All servers
                </button>
                <div className="row">
                  <h1>{selected ? s.host_id : "Inventory"}</h1>
                  {id && (
                    <select
                      aria-label="Current snapshot"
                      value={id}
                      onChange={(e) => open(e.target.value)}
                    >
                      {list.map((v) => (
                        <option key={v.snapshot_id} value={v.snapshot_id}>
                          {v.host_id} · {stamp(v)}
                        </option>
                      ))}
                    </select>
                  )}
                  {editable && current?.canScan && !current.job && (
                    <button
                      className="primary"
                      onClick={() => scan(current.id)}
                    >
                      New scan
                    </button>
                  )}
                </div>
                <nav className="tabs" aria-label="Inventory pages">
                  {detailPages.map((p) => (
                    <button
                      aria-current={page === p}
                      key={p}
                      onClick={() => P(p)}
                    >
                      {p}
                    </button>
                  ))}
                </nav>
                {!selected && (
                  <p>{id ? "Opening snapshot…" : "No snapshot selected."}</p>
                )}
                {selected && (
                  <div key={id}>
                    {s.host_id === "demo" &&
                      s.assets["demo:host:host"]?.name === "staging" && (
                        <p className="notice">
                          Synthetic demonstration · No live host connected
                        </p>
                      )}
                    {!complete(s) && (
                      <p className="warn">
                        Incomplete discovery · Check collector results in
                        Overview.
                      </p>
                    )}
                    {page === "Overview" && <Overview s={s} go={P} />}
                    {page === "Infrastructure map" && <Topology s={s} />}
                    {page === "Inventory" && <Inventory s={s} />}
                    {page === "Snapshots" && (
                      <section>
                        <h2>All snapshots</h2>
                        {list.map((v) => (
                          <article key={v.snapshot_id}>
                            <button onClick={() => open(v.snapshot_id)}>
                              {v.host_id} · {stamp(v)}
                            </button>{" "}
                            {status(complete(v) ? "success" : "partial")}
                            <p>
                              <small>
                                {Object.entries(v.collector_status)
                                  .map(([k, x]) => k + " · " + x)
                                  .join(" / ")}
                              </small>
                            </p>
                            <code>{v.snapshot_id}</code>
                          </article>
                        ))}
                      </section>
                    )}
                    {page === "Changes" && (
                      <Changes s={s} list={list} baseline={baseline} />
                    )}
                    {page === "Exports" && (
                      <section>
                        <h2>Download snapshot</h2>
                        <Workloads s={s} />
                        {s.findings
                          ?.filter((f) => f.category === "recovery")
                          .map((f, i) => (
                            <p key={i} className="warn">
                              {f.summary}
                            </p>
                          ))}
                        <p>
                          Compose includes running Docker containers only. Host
                          services and Nginx routes require separate recovery.
                        </p>
                        <p>
                          Files can reveal internal topology. Verify the Compose
                          draft in isolation and supply secrets and volume data
                          separately.
                        </p>
                        <div className="row">
                          {Object.entries({
                            json: "JSON",
                            markdown: "Markdown",
                            mermaid: "Application map",
                            "mermaid-full": "Full Mermaid",
                            compose: "Compose draft",
                          }).map(([f, name]) => (
                            <a
                              key={f}
                              href="#download"
                              onClick={(event) => {
                                event.preventDefault();
                                download(id, f).catch((e) => E(e.message));
                              }}
                            >
                              {name}
                            </a>
                          ))}
                        </div>
                      </section>
                    )}
                  </div>
                )}
              </>
            )}
          </>
        )}
      </main>
    </div>
  );
}
createRoot(document.getElementById("app")).render(<App />);
