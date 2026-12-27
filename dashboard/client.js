const fragment = new URLSearchParams(location.hash.slice(1));
if (fragment.has("session")) {
  sessionStorage.setItem("infradna", fragment.get("session"));
  history.replaceState(null, "", location.pathname);
}
export const writable = !!sessionStorage.getItem("infradna");
export async function request(path, method = "GET", body) {
  const response = await fetch("/api/v1/" + path, {
    method,
    headers:
      method === "GET"
        ? {}
        : {
            "X-InfraDNA-Token": sessionStorage.getItem("infradna") || "",
            "Content-Type": "application/json",
          },
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await response.json();
  if (!response.ok)
    throw Error(
      data.message || "Request failed. Check your dashboard session.",
    );
  return data;
}
export const stamp = (s) =>
  new Date(s.captured_at_utc).toLocaleString() +
  " · " +
  s.snapshot_id.slice(0, 8);
export const complete = (s) =>
  Object.values(s.collector_status).every((v) => v === "success");
