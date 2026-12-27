import { build } from "esbuild";
import { readFileSync, writeFileSync, existsSync } from "node:fs";

const result = await build({
  entryPoints: ["app.jsx"],
  bundle: true,
  minify: true,
  outfile: "../src/infradna/app.js",
  metafile: true,
});
const grouped = new Map();
for (const name of Object.keys(result.metafile.inputs)) {
  const pkg = name.match(/^node_modules\/((?:@[^/]+\/)?[^/]+)/)?.[1];
  if (!pkg) continue;
  const root = "node_modules/" + pkg;
  const file = ["LICENSE", "LICENSE.md", "LICENSE.txt"]
    .map((f) => root + "/" + f)
    .find(existsSync);
  if (!file && pkg !== "react-compiler-runtime")
    throw Error("Missing license for " + pkg);
  const body = readFileSync(file || "node_modules/react/LICENSE", "utf8")
    .replaceAll("\r", "")
    .trim();
  if (!grouped.has(body)) grouped.set(body, new Set());
  grouped.get(body).add(pkg);
}
const notices = Array.from(
  grouped,
  ([text, names]) => "## " + [...names].sort().join(", ") + "\n\n" + text,
).sort();
writeFileSync(
  "../THIRD_PARTY_NOTICES.md",
  "# Bundled dashboard licenses\n\n" + notices.join("\n\n") + "\n",
);
