import { chromium } from "playwright";
import assert from "node:assert/strict";
const browser = await chromium.launch({
  channel: process.platform === "win32" ? "chrome" : undefined,
  headless: true,
});
const page = await browser.newPage({ viewport: { width: 1360, height: 940 } });
page.setDefaultTimeout(6500);
const errors = [];
page.on("pageerror", (e) => errors.push(e.message));
const btn = (name) => page.getByRole("button", { name, exact: true });
const click = async (name) => btn(name).click();
const shot = async (name) =>
  page.screenshot({ path: ".demo/" + name + ".png", fullPage: true });
try {
  await page.goto(process.env.LAB_URL + "#session=" + process.env.LAB_TOKEN);
  await page.getByRole("heading", { name: "Collector results" }).waitFor();
  await page.getByText("1 running · 2 not running").waitFor();
  assert(!page.url().includes("#"));
  await shot("overview");
  await page.getByText("Listening ports · 1 of 2 with process names").click();
  await page.getByRole("cell", { name: "api", exact: true }).waitFor();
  await page.getByText("Nginx routes · 1 configured").click();
  await page.getByRole("cell", { name: "localhost:8000" }).waitFor();
  await click("Infrastructure map");
  await page.locator(".react-flow__node").first().waitFor();
  await page.waitForTimeout(500);
  await shot("map");
  const nodes = page.locator(".react-flow__node");
  assert.equal(await nodes.filter({ hasText: "exited" }).count(), 0);
  assert.equal(await nodes.filter({ hasText: "localhost:8000" }).count(), 1);
  assert.equal(await nodes.filter({ hasText: "socket · api" }).count(), 1);
  await page.getByRole("button", { name: /^Full inventory/ }).click();
  await nodes.filter({ hasText: "retired-web" }).waitFor();
  await click("Application");
  await nodes.filter({ hasText: "retired-web" }).waitFor({ state: "detached" });
  await page.locator(".react-flow__controls-button").first().click();
  await page
    .locator(".react-flow__node")
    .filter({ hasText: "web" })
    .first()
    .click();
  await page.locator("aside").waitFor();
  await click("Inventory");
  await page.getByLabel("Search inventory").fill("frontend");
  await page.locator("summary").first().click();
  await click("Changes");
  await page
    .getByText(/example\/web:v1/)
    .first()
    .waitFor();
  await shot("changes");
  await click("Exports");
  await page.getByText("Excluded from Compose recovery (2)").click();
  await page.getByText("retired-web · exited").waitFor();
  const ready = page.waitForEvent("download");
  await page.getByRole("link", { name: "Compose draft" }).click();
  assert((await ready).suggestedFilename().endsWith(".draft.yml"));
  await click("Hosts");

  await page.getByLabel("Host or IP address").fill("lab.invalid");
  await page.getByLabel("SSH user").fill("inventory");
  await click("Choose PEM or SSH key");
  await page.getByText("fixture.pem").waitFor();
  assert(!(await page.getByLabel(/Verify new EC2/).isChecked()));
  await click("Test & save");
  await page.getByText(/No login has been attempted/).waitFor();
  await click("Go back");
  await click("Test & save");
  await click("Fingerprint matches · connect");
  await page.getByText(/SSH connection verified/).waitFor();
  await click("Scan host-lab-invalid");
  const check = page.getByLabel(/Allow a read-only sudo check/);
  assert(!(await check.isChecked()));
  assert(await page.getByLabel("nginx", { exact: true }).isChecked());
  await check.check();
  await page.getByLabel("network", { exact: true }).uncheck();
  assert.equal(await check.count(), 0);
  await page.getByLabel("network", { exact: true }).check();
  assert(!(await check.isChecked()));
  await click("Start scan");
  await click("Cancel scan");
  await page.getByText("Cancelled. No snapshot saved.").waitFor();
  await click("Close");
  await click("Scan host-lab-invalid");
  await click("Start scan");
  await page
    .getByRole("heading", { name: "host-lab-invalid", exact: true, level: 1 })
    .waitFor();
  await page.setViewportSize({ width: 390, height: 844 });
  for (const name of [
    "Overview",
    "Infrastructure map",
    "Hosts",
    "Inventory",
    "Snapshots",
    "Changes",
    "Exports",
  ]) {
    await click(name);
    await page.waitForTimeout(150);
    if (name === "Overview")
      await page.screenshot({ path: ".demo/mobile.png", fullPage: true });
    assert(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= window.innerWidth,
      ),
      name,
    );
  }
  assert.deepEqual(errors, []);
  console.log("Desktop and mobile UI checks passed.");
} finally {
  await browser.close();
}
