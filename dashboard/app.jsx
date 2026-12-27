import React, { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import Topology, { Details, Filter } from "./Map";
import { Hosts, Scan } from "./Hosts";
import { request, stamp, writable, complete } from "./client";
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
function Changes({ s, list }) {
  const others = list.filter(
    (v) => v.host_id === s.host_id && v.snapshot_id !== s.snapshot_id,
  );
  const [base, B] = useState(
      others.find((x) => x.captured_at_utc < s.captured_at_utc)?.snapshot_id ||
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
function App() {
  const [list, L] = useState([]),
    [hosts, H] = useState([]),
    [session, M] = useState(),
    [id, I] = useState(""),
    [s, S] = useState(),
    [page, P] = useState("Overview"),
    [error, E] = useState(""),
    [target, T] = useState("");
  async function refresh(preferred) {
    const [m, h, l] = await Promise.all(
      ["session", "hosts", "snapshots"].map((p) => request(p)),
    );
    M(m);
    H(h);
    L(l);
    I(preferred || id || l[0]?.snapshot_id || "");
  }
  useEffect(() => {
    refresh().catch((e) => E(e.message));
  }, []);
  useEffect(() => {
    let active = true;
    S(null);
    if (id)
      request("snapshots/" + id)
        .then((v) => active && S(v))
        .catch((e) => active && E(e.message));
    return () => {
      active = false;
    };
  }, [id]);
  const editable = writable && !session?.read_only;
  function open(key) {
    I(key);
    P("Overview");
  }
  async function done(key) {
    try {
      await refresh(key);
      open(key);
      T("");
    } catch (e) {
      E(e.message);
    }
  }
  const selected = s && s.snapshot_id === id;
  const canScan =
    editable &&
    selected &&
    (hosts.some((h) => h.id === s.host_id) ||
      (session.local && s.host_id === "local"));
  return (
    <>
      <header>
        <svg
          width="30"
          height="30"
          viewBox="0 0 30 30"
          fill="none"
          stroke="#8de6bd"
          strokeWidth="3"
          aria-hidden="true"
        >
          <path d="M4 3C4 15 26 15 26 27M26 3C26 15 4 15 4 27M6 7H24M6 23H24" />
        </svg>
        <strong>InfraDNA</strong>
        <small>
          Local inventory · {editable ? "Scan controls enabled" : "Read only"}
        </small>
      </header>
      <main>
        <div className="row">
          <h1>{selected ? s.host_id : "Infrastructure"}</h1>
          {id && (
            <select
              aria-label="Current snapshot"
              value={id}
              onChange={(e) => I(e.target.value)}
            >
              {list.map((v) => (
                <option key={v.snapshot_id} value={v.snapshot_id}>
                  {v.host_id} · {stamp(v)}
                </option>
              ))}
            </select>
          )}
          {!target && editable && (
            <button
              className="primary"
              onClick={() => (canScan ? T(s.host_id) : P("Hosts"))}
            >
              {canScan ? "New scan" : "Manage hosts"}
            </button>
          )}
        </div>
        <nav aria-label="Inventory pages">
          {[
            "Overview",
            "Hosts",
            "Infrastructure map",
            "Inventory",
            "Snapshots",
            "Changes",
            "Exports",
          ].map((p) => (
            <button aria-current={page === p} key={p} onClick={() => P(p)}>
              {p}
            </button>
          ))}
        </nav>
        {error && (
          <p role="alert">
            {error} <button onClick={() => location.reload()}>Retry</button>
          </p>
        )}
        {!session && !error && <p>Loading inventory…</p>}
        {session && !editable && (page === "Hosts" || !id) && (
          <p>
            Read only. Open the private link printed by{" "}
            <code>infradna dashboard</code> to add profiles and run scans.
          </p>
        )}
        {target && <Scan target={target} done={done} close={() => T("")} />}
        {session && page === "Hosts" && (
          <Hosts
            hosts={hosts}
            list={list}
            editable={editable && !target}
            session={session}
            refresh={refresh}
            open={open}
            scan={T}
          />
        )}
        {session && !id && page !== "Hosts" && (
          <section>
            <h2>Capture your first snapshot</h2>
            <p>
              Add an authorized server or scan from the terminal and refresh.
            </p>
            <button onClick={() => P("Hosts")}>Open hosts</button>
            <pre>infradna scan --profile staging</pre>On Linux, use{" "}
            <code>infradna scan --local</code>.
          </section>
        )}
        {selected && page !== "Hosts" && (
          <div key={id}>
            {s.host_id === "demo" &&
              s.assets["demo:host:host"]?.name === "staging" && (
                <p className="notice">
                  Synthetic demonstration · No live host connected
                </p>
              )}
            {!complete(s) && (
              <p className="warn">
                Incomplete discovery · Check collector results in Overview.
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
            {page === "Changes" && <Changes s={s} list={list} />}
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
                  Compose includes running Docker containers only. Host services
                  and Nginx routes require separate recovery.
                </p>
                <p>
                  Files can reveal internal topology. Verify the Compose draft
                  in isolation and supply secrets and volume data separately.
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
                      href={"/api/v1/snapshots/" + id + "/export?format=" + f}
                    >
                      {name}
                    </a>
                  ))}
                </div>
              </section>
            )}
          </div>
        )}
      </main>
    </>
  );
}
createRoot(document.getElementById("app")).render(<App />);
