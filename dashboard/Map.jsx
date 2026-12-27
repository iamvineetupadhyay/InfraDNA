import React, { useMemo, useState } from "react";
import {
  ReactFlow,
  Position,
  Background,
  Controls,
  MarkerType,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";

export function Details({ asset }) {
  return (
    <dl>
      {Object.entries(asset.attributes).map(([k, v]) => (
        <div key={k}>
          <dt>{k.replaceAll("_", " ")}</dt>
          <dd>
            {Array.isArray(v)
              ? v.length
                ? v.map((x, i) => (
                    <div key={i}>
                      {typeof x === "object" ? JSON.stringify(x) : String(x)}
                    </div>
                  ))
                : "None recorded"
              : String(v)}
          </dd>
        </div>
      ))}
    </dl>
  );
}
export function Filter({ assets, type, pick }) {
  return (
    <select
      aria-label="Asset type"
      value={type}
      onChange={(e) => pick(e.target.value)}
    >
      <option value="">All asset types</option>
      {[...new Set(Object.values(assets).map((a) => a.type))]
        .sort()
        .map((t) => (
          <option key={t}>{t}</option>
        ))}
    </select>
  );
}
const caption = (a) => {
  if (a.type === "container" || a.type === "service")
    return a.type + " · " + (a.attributes.state || "unknown");
  if (a.type === "socket")
    return (
      "socket · " +
      (a.attributes.processes?.join(", ") ||
        (a.attributes.service_units?.length
          ? "unit " + a.attributes.service_units.join(", ")
          : "owner unknown"))
    );
  return a.type;
};
function layout(assets, keys, links) {
  const cols = new Map(),
    levels = new Map(),
    parents = new Map();
  for (const k of keys) levels.set(k, assets[k].type === "host" ? 0 : 1);
  // Bound depth for noisy or cyclic proxy configurations.
  for (let pass = 0; pass < 5; pass++) {
    let changed = false;
    for (const e of links) {
      if (!keys.has(e.source_id) || !keys.has(e.target_id) || e.kind === "has")
        continue;
      const level = Math.min(6, levels.get(e.source_id) + 1);
      if (level > levels.get(e.target_id)) {
        levels.set(e.target_id, level);
        parents.set(e.target_id, e.source_id);
        changed = true;
      }
    }
    if (!changed) break;
  }
  for (const k of keys) {
    const level = levels.get(k);
    if (!cols.has(level)) cols.set(level, []);
    cols.get(level).push(k);
  }
  const positions = new Map();
  const nodes = [],
    height = Math.max(0, ...Array.from(cols.values(), (items) => items.length));
  [...cols.keys()]
    .sort((a, b) => a - b)
    .forEach((n, col) => {
      const items = cols.get(n);
      items.sort(
        (a, b) =>
          (positions.get(parents.get(a)) ?? 0) -
            (positions.get(parents.get(b)) ?? 0) || a.localeCompare(b),
      );
      items.forEach((id, i) => {
        const a = assets[id];
        const y =
          items.length === 1
            ? (height - 1) * 54
            : (i * (height - 1) * 108) / (items.length - 1);
        positions.set(id, y);
        nodes.push({
          id,
          sourcePosition: Position.Right,
          targetPosition: Position.Left,
          position: {
            x: col * 370,
            y,
          },
          ariaLabel: caption(a) + " " + a.name,
          data: {
            label: (
              <div title={caption(a) + " · " + a.name}>
                <small>{caption(a)}</small>
                <div>{a.name}</div>
              </div>
            ),
          },
          className:
            a.type === "host"
              ? "rootNode"
              : a.type === "container" && a.attributes.state !== "running"
                ? "inactiveNode"
                : "",
        });
      });
    });
  const edges = links
    .filter((e) => keys.has(e.source_id) && keys.has(e.target_id))
    .map((e, i) => ({
      id: String(i),
      source: e.source_id,
      target: e.target_id,
      label: e.kind + " · " + e.confidence,
      markerEnd: { type: MarkerType.ArrowClosed },
      style: {
        stroke: e.confidence === "inferred" ? "#925021" : "#55877a",
        strokeWidth: 1.6,
        strokeDasharray: e.confidence === "inferred" ? "5 4" : undefined,
      },
      data: e,
    }));
  return { nodes, edges };
}
export default function Topology({ s }) {
  const [full, setFull] = useState(!s.application_ids?.length);
  const [type, T] = useState(""),
    [selected, S] = useState(""),
    [page, P] = useState(0),
    [query, Q] = useState(""),
    [edge, E] = useState();
  const { assets, relationships } = s;
  const visible = full ? Object.keys(assets) : s.application_ids;
  const allowed = new Set(visible);
  const scoped = relationships.filter(
    (e) => allowed.has(e.source_id) && allowed.has(e.target_id),
  );
  const connected = new Set(
    scoped.filter((e) => e.kind !== "has").map((e) => e.target_id),
  );
  const projected = full
    ? scoped
    : scoped.filter((e) => e.kind !== "has" || !connected.has(e.target_id));
  const matches = visible.filter(
    (k) =>
      (!type || assets[k].type === type) &&
      (assets[k].name + " " + caption(assets[k]))
        .toLowerCase()
        .includes(query.toLowerCase()),
  );
  const pageSize = 16;
  const focus = new Set(
    matches.slice(page * pageSize, page * pageSize + pageSize),
  );
  const links = projected.filter(
    (e) => focus.has(e.source_id) || focus.has(e.target_id),
  );
  const keys = new Set(focus);
  for (const e of links) {
    if (keys.size >= 32) break;
    if (
      e.kind === "has" &&
      focus.has(e.source_id) &&
      !focus.has(e.target_id) &&
      !type &&
      !query
    )
      continue;
    keys.add(e.source_id);
    keys.add(e.target_id);
  }
  const graph = useMemo(
    () => layout(assets, keys, links),
    [s, type, page, query, full],
  );
  const reset = () => {
    P(0);
    S("");
    E(null);
  };
  const choose = (k) => {
    S(k);
    E(null);
  };
  const rows = selected
    ? scoped.filter((e) => e.source_id === selected || e.target_id === selected)
    : scoped.filter((e) => focus.has(e.source_id) || focus.has(e.target_id));
  return (
    <section>
      <div className="row">
        <h2 className="grow">Infrastructure map</h2>
      </div>
      <div className="row map-tools">
        <button
          aria-pressed={!full}
          disabled={!s.application_ids?.length}
          onClick={() => {
            setFull(false);
            T("");
            Q("");
            reset();
          }}
        >
          Application
        </button>
        <button
          aria-pressed={full}
          onClick={() => {
            setFull(true);
            T("");
            Q("");
            reset();
          }}
        >
          Full inventory · {Object.keys(assets).length}
        </button>
        <input
          placeholder="Find a node"
          aria-label="Find a node"
          value={query}
          onChange={(e) => {
            Q(e.target.value);
            reset();
          }}
        />
        <Filter
          assets={Object.fromEntries(visible.map((k) => [k, assets[k]]))}
          type={type}
          pick={(v) => {
            T(v);
            reset();
          }}
        />
      </div>
      <p>
        {keys.size} nodes shown.{" "}
        {full
          ? "Includes inactive resources."
          : "Running containers, proxy routes and related resources."}{" "}
        Dashed lines indicate inferred matches.
      </p>
      {matches.length > pageSize && (
        <div className="row">
          <button
            disabled={!page}
            onClick={() => {
              reset();
              P(page - 1);
            }}
          >
            Previous
          </button>
          {page + 1} / {Math.ceil(matches.length / pageSize)}
          <button
            disabled={(page + 1) * pageSize >= matches.length}
            onClick={() => {
              reset();
              P(page + 1);
            }}
          >
            Next
          </button>
        </div>
      )}
      {keys.size > 0 && (
        <div className="map">
          <ReactFlow
            key={JSON.stringify([type, page, query, full])}
            {...graph}
            fitView
            fitViewOptions={{ padding: "22px", maxZoom: 1.05 }}
            minZoom={0.1}
            maxZoom={2.5}
            nodesDraggable={false}
            nodesConnectable={false}
            onNodeClick={(_, node) => choose(node.id)}
            onEdgeClick={(_, e) => {
              S("");
              E(e.data);
            }}
            onPaneClick={() => choose("")}
          >
            <Background color="#cad9d3" gap={20} />
            <Controls showInteractive={false} />
          </ReactFlow>
        </div>
      )}
      {selected && (
        <aside>
          <button onClick={() => choose("")}>Clear selection</button>
          <h3>{assets[selected].name}</h3>
          <Details asset={assets[selected]} />
        </aside>
      )}
      {edge && (
        <p>
          <b>
            {assets[edge.source_id].name} {edge.kind}{" "}
            {assets[edge.target_id].name}
          </b>{" "}
          · {edge.confidence} · {edge.evidence}
        </p>
      )}
      <h3>Relationship evidence</h3>
      {!rows.length ? (
        <p>No matching relationships.</p>
      ) : (
        <div className="scroll">
          <table className="evidence">
            <thead>
              <tr>
                <th>Source</th>
                <th>Relationship</th>
                <th>Target</th>
                <th>Confidence</th>
                <th>Evidence</th>
              </tr>
            </thead>
            <tbody>
              {rows.slice(0, 500).map((e, i) => (
                <tr key={i}>
                  <td>
                    <button onClick={() => choose(e.source_id)}>
                      {assets[e.source_id].name}
                    </button>
                  </td>
                  <td>{e.kind}</td>
                  <td>
                    <button onClick={() => choose(e.target_id)}>
                      {assets[e.target_id].name}
                    </button>
                  </td>
                  <td>{e.confidence}</td>
                  <td>{e.evidence}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {rows.length > 500 && (
            <p>
              Showing the first 500 relationships. Filter by asset or use a JSON
              export for all evidence.
            </p>
          )}
        </div>
      )}
    </section>
  );
}
