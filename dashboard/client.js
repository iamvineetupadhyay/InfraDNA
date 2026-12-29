const fragment = new URLSearchParams(location.hash.slice(1));
if (fragment.has("session")) {
  sessionStorage.setItem("infradna", fragment.get("session"));
  history.replaceState(null, "", location.pathname);
}
export const writable = !!sessionStorage.getItem("infradna");
async function fetchLocal(path, method = "GET", body) {
  const token = sessionStorage.getItem("infradna");
  if (!token)
    throw Error(
      "Open the private link printed by infradna dashboard in your terminal.",
    );
  const response = await fetch("/api/v1/" + path, {
    method,
    mode: "same-origin",
    redirect: "error",
    headers:
      method === "GET"
        ? { "X-InfraDNA-Token": token }
        : {
            "X-InfraDNA-Token": token,
            "Content-Type": "application/json",
          },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (!response.ok)
    throw Error(
      (await response.json()).message ||
        "Request failed. Check your dashboard session.",
    );
  return response;
}
export async function request(path, method, body) {
  return (await fetchLocal(path, method, body)).json();
}
export async function download(id, format) {
  const response = await fetchLocal(
    "snapshots/" + id + "/export?format=" + format,
  );
  const a = document.createElement("a");
  a.download = response.headers
    .get("Content-Disposition")
    .match(/filename="([^"]+)"/)[1];
  a.href = URL.createObjectURL(await response.blob());
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 30000);
}
export const stamp = (s) =>
  new Date(s.captured_at_utc).toLocaleString() +
  " · " +
  s.snapshot_id.slice(0, 8);
export const complete = (s) =>
  Object.values(s.collector_status).every((v) => v === "success");
