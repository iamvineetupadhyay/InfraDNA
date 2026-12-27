import React, { useState, useEffect, useRef } from "react";
import { request, stamp, complete } from "./client";

function ConnectionForm({ profile, cancel, saved }) {
  const form = useRef(null),
    advanced = useRef(null);
  const [review, setReview] = useState(null);
  const [useAWS, setAWS] = useState(false);
  const [key, K] = useState(null),
    [busy, B] = useState(""),
    [error, E] = useState("");
  useEffect(() => {
    if (profile) form.current.scrollIntoView({ block: "nearest" });
  }, [profile]);
  async function choose() {
    B("pick");
    E("");
    try {
      const result = await request("key-selection", "POST", {});
      if (result.selection) {
        K(result);
      }
    } catch (e) {
      E(e.message);
    } finally {
      B("");
    }
  }
  async function submit(event) {
    event.preventDefault();
    const data = Object.fromEntries(new FormData(form.current));
    if (busy || review) return;
    await check({
      ...data,
      host: data.host.trim(),
      user: data.user.trim(),
      id:
        data.id.trim() ||
        (
          "host-" +
          data.host
            .trim()
            .toLowerCase()
            .replace(/[^a-z0-9_-]/g, "-")
        ).slice(0, 63),
      auto_ec2: useAWS,
      preview_unknown: true,
      port: Number(data.port),
      selection: key?.selection,
      fingerprint: data.fingerprint.trim() || null,
      update: !!profile,
    });
  }
  async function check(payload) {
    B("test");
    E("");
    try {
      const result = await request("connections", "POST", payload);
      if (result.confirmation_required) {
        setReview({ payload, fingerprint: result.fingerprint });
        return;
      }
      setReview(null);
      form.current.reset();
      K(null);
      setAWS(false);
      advanced.current.open = false;
      await saved(result.id, result.verified_by);
    } catch (e) {
      setReview(null);
      if (/profile name|settings/i.test(e.message))
        advanced.current.open = true;
      E(e.message);
    } finally {
      B("");
    }
  }
  return (
    <form ref={form} onSubmit={submit}>
      <h2>{profile ? "Change SSH key for " + profile.id : "Add SSH host"}</h2>
      <p>
        For EC2, use the instance address and the login for its Linux image.
        Ubuntu normally uses <code>ubuntu</code> and Amazon Linux uses{" "}
        <code>ec2-user</code>.
      </p>
      <fieldset disabled={!!busy || !!review} className="connection">
        <div className="row fields">
          <label>
            Host or IP address
            <input
              name="host"
              defaultValue={profile?.host}
              readOnly={!!profile}
              required
              placeholder="server.example.org"
              autoCapitalize="none"
            />
          </label>
          <label>
            SSH user
            <input
              name="user"
              defaultValue={profile?.user}
              readOnly={!!profile}
              required
              placeholder="ubuntu"
              autoCapitalize="none"
            />
          </label>
        </div>
        <h3>Authentication</h3>
        <div className="row">
          <button type="button" onClick={choose}>
            {key ? "Choose another key" : "Choose PEM or SSH key"}
          </button>
          {key ? (
            <>
              <b>{key.filename}</b>
              <button
                type="button"
                onClick={() => {
                  K(null);
                  setAWS(false);
                }}
              >
                Use SSH agent
              </button>
            </>
          ) : (
            <span>Using SSH agent or default keys</span>
          )}
        </div>
        <p>
          <small>
            No AWS setup required. InfraDNA saves the local key path only. For
            encrypted keys, unlock your SSH agent first.
          </small>
        </p>
        <details ref={advanced}>
          <summary>
            Advanced settings · profile name, port and manual verification
          </summary>
          <label>
            <input
              type="checkbox"
              checked={useAWS}
              onChange={(e) => setAWS(e.target.checked)}
            />{" "}
            Verify new EC2 hosts automatically with AWS CLI
          </label>
          {useAWS && (
            <p>
              <small>
                For an unknown host, InfraDNA looks up its address in your
                configured AWS account and region and checks the instance boot
                log. No private key is sent to AWS.
              </small>
            </p>
          )}
          <div className="row fields">
            <label>
              Profile name
              <input
                name="id"
                readOnly={!!profile}
                defaultValue={profile?.id}
                maxLength={63}
                pattern="[a-zA-Z0-9_][a-zA-Z0-9_\x2d]*"
                title="Use letters, numbers, underscores or hyphens. No spaces."
                placeholder="Generated from address"
              />
            </label>
            <label>
              Port
              <input
                name="port"
                readOnly={!!profile}
                required
                type="number"
                min="1"
                max="65535"
                defaultValue={profile?.port || 22}
              />
            </label>
          </div>
          <label>
            ED25519 host fingerprint
            <input
              className="fingerprint"
              name="fingerprint"
              pattern="SHA256:[A-Za-z0-9+\x2f]{43}"
              title="Enter the complete ED25519 fingerprint starting with SHA256:"
              placeholder="SHA256:…  ·  Leave blank for a trusted host"
              spellCheck="false"
              autoComplete="off"
            />
          </label>

          <p>
            In the EC2 console, select the instance and open{" "}
            <b>Actions → Monitor and troubleshoot → Get system log</b>. Under{" "}
            <code>BEGIN SSH HOST KEY FINGERPRINTS</code> copy only the{" "}
            <code>SHA256:…</code> value on the ED25519 line. This identifies the
            server. Your key pair fingerprint identifies a different key.
          </p>
          <p>
            If OpenSSH already trusts the server in known_hosts, leave this
            blank. Check any changed server key independently before continuing.
          </p>
        </details>
        <div className="row">
          <button className="primary">
            {busy === "test" ? "Verifying host…" : "Test & save"}
          </button>
          {profile && (
            <button type="button" onClick={cancel}>
              Cancel
            </button>
          )}
        </div>
      </fieldset>
      {review && (
        <aside
          className="host-review"
          role="region"
          aria-label="Verify server identity"
        >
          <h3>
            Verify {review.payload.host} on port {review.payload.port}
          </h3>
          <p>
            This is the first connection. Compare this ED25519 fingerprint with
            the one from your server administrator or the instance system log
            before continuing.
          </p>
          <pre>{review.fingerprint}</pre>
          <p>
            No login has been attempted. InfraDNA will remember this key after a
            successful login and block changes.
          </p>
          <div className="row">
            <button
              type="button"
              disabled={!!busy}
              onClick={() => setReview(null)}
            >
              Go back
            </button>
            <button
              type="button"
              disabled={!!busy}
              className="primary"
              onClick={() =>
                check({ ...review.payload, fingerprint: review.fingerprint })
              }
            >
              {busy ? "Connecting…" : "Fingerprint matches · connect"}
            </button>
          </div>
        </aside>
      )}
      {busy === "pick" && (
        <p role="status">Select your private key in the desktop file window.</p>
      )}
      {error && <p role="alert">{error}</p>}
    </form>
  );
}
export function Hosts({ hosts, list, editable, session, refresh, open, scan }) {
  const [editing, edit] = useState(null),
    [notice, notify] = useState("");
  const targets = session.local ? [{ id: "local" }, ...hosts] : hosts;
  async function saved(id, source) {
    edit(null);
    notify(
      "SSH connection verified for " +
        id +
        " via " +
        source +
        ". Select Scan to collect inventory.",
    );
    await refresh();
  }
  return (
    <section>
      <h2>Connected profiles</h2>
      {notice && (
        <p role="status">
          <b>{notice}</b>
        </p>
      )}
      {!targets.length && (
        <p>No profiles yet. Add a host you are authorized to inspect.</p>
      )}
      {targets.map((p) => {
        const latest = list.find((s) => s.host_id === p.id);
        return (
          <article key={p.id} className="row">
            <div className="grow">
              <b>{p.id}</b>
              <br />
              <small>
                {p.user
                  ? p.user + "@" + p.host + " · port " + p.port
                  : "Local Linux"}{" "}
                ·{" "}
                {latest
                  ? complete(latest)
                    ? "Complete"
                    : "Partial"
                  : "Never scanned"}
              </small>
            </div>
            {latest && (
              <button onClick={() => open(latest.snapshot_id)}>
                {stamp(latest)}
              </button>
            )}
            {editable && p.user && (
              <button
                onClick={() => {
                  notify("");
                  edit(p);
                }}
              >
                Change key
              </button>
            )}
            {editable && (
              <button onClick={() => scan(p.id)}>Scan {p.id}</button>
            )}
          </article>
        );
      })}
      <hr />
      {editable ? (
        <ConnectionForm
          key={editing?.id || "new"}
          profile={editing}
          cancel={() => edit(null)}
          saved={saved}
        />
      ) : (
        <p>
          Use the private dashboard link to add or edit a profile when no scan
          is open.
        </p>
      )}
    </section>
  );
}
const names = ["system", "resources", "network", "services", "nginx", "docker"];
export function Scan({ target, done, close }) {
  const [job, setJob] = useState(),
    [network, setNetwork] = useState(true),
    [error, fail] = useState(""),
    [busy, setBusy] = useState(false);
  const active =
    job && ["queued", "running", "cancelling"].includes(job.status);
  async function start(e) {
    e.preventDefault();
    const data = new FormData(e.currentTarget),
      collectors = data.getAll("collector");
    if (!collectors.length) {
      fail("Choose at least one collector.");
      return;
    }
    setBusy(true);
    fail("");
    try {
      setJob(
        await request("scans", "POST", {
          profile: target,
          collectors,
          docker: collectors.includes("docker"),
          privileged_owners: network && data.has("privileged_owners"),
          timeout: Number(data.get("timeout")),
          total: Number(data.get("total")),
        }),
      );
    } catch (e) {
      fail(e.message);
    } finally {
      setBusy(false);
    }
  }
  useEffect(() => {
    if (!active) return;
    let live = true;
    const timer = setTimeout(async () => {
      try {
        const next = await request("scans/" + job.id);
        if (!live) return;
        setJob(next);
        if (next.snapshot_id) done(next.snapshot_id);
      } catch (e) {
        if (live) fail(e.message);
      }
    }, 600);
    return () => {
      live = false;
      clearTimeout(timer);
    };
  }, [job]);
  async function cancel() {
    try {
      setJob(await request("scans/" + job.id, "DELETE"));
    } catch (e) {
      fail(e.message);
    }
  }
  return (
    <section className="scan">
      <div className="row">
        <h2 className="grow">Scan {target}</h2>
        {!active && !busy && <button onClick={close}>Close</button>}
      </div>
      {!job ? (
        <form onSubmit={start}>
          <fieldset>
            <legend>Collectors</legend>
            <div className="row">
              {names.map((c) => (
                <label key={c}>
                  <input
                    type="checkbox"
                    name="collector"
                    value={c}
                    defaultChecked={c !== "docker"}
                    onChange={
                      c === "network"
                        ? (e) => setNetwork(e.target.checked)
                        : undefined
                    }
                  />{" "}
                  {c}
                </label>
              ))}
            </div>
          </fieldset>
          <p>
            Only select Docker if you are authorized to access its privileged
            daemon. Standard scans run without sudo or remote installation.
          </p>
          {network && target !== "local" && (
            <fieldset>
              <legend>Process visibility</legend>
              <label>
                <input type="checkbox" name="privileged_owners" /> Allow a
                read-only sudo check for missing process names on this scan
              </label>
              <div>
                <small>
                  Only <code>sudo -n /usr/bin/ss -H -lntup</code> can run with
                  elevated permissions. InfraDNA never asks for a password or
                  saves this choice.
                </small>
              </div>
            </fieldset>
          )}
          <div className="row fields">
            <label>
              Command timeout (s)
              <input
                name="timeout"
                type="number"
                min="1"
                max="60"
                required
                defaultValue="10"
              />
            </label>
            <label>
              Total timeout (s)
              <input
                required
                name="total"
                type="number"
                min="1"
                max="300"
                defaultValue="60"
              />
            </label>
            <button className="primary" disabled={busy}>
              Start scan
            </button>
          </div>
        </form>
      ) : (
        <div role="status">
          <p>
            <b>{job.status}</b>
          </p>
          <div className="row">
            {Object.entries(job.collectors).map(([k, v]) => (
              <span key={k}>
                {k} · {v}
              </span>
            ))}
          </div>
          {job.warnings.map((w, i) => (
            <p key={i}>{w}</p>
          ))}
          {active && (
            <button disabled={job.status === "cancelling"} onClick={cancel}>
              Cancel scan
            </button>
          )}
          {job.snapshot_id && (
            <button onClick={() => done(job.snapshot_id)}>View snapshot</button>
          )}
        </div>
      )}
      {error && (
        <p role="alert">
          {error}{" "}
          {job && (
            <button
              onClick={() => {
                fail("");
                setJob({ ...job });
              }}
            >
              Refresh status
            </button>
          )}
        </p>
      )}
    </section>
  );
}
