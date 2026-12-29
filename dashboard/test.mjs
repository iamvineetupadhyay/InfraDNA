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
  await page.evaluate(() => {
    window.notices = [];
    window.Notification = class {
      static permission = "granted";
      static requestPermission() {
        return Promise.resolve("granted");
      }
      constructor(title, options) {
        window.notices.push({ title, ...options });
      }
    };
  });
  await btn("demo").waitFor();
  await shot("servers");
  await page.setViewportSize({ width: 390, height: 844 });
  await shot("servers-mobile");
  assert(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= window.innerWidth,
    ),
  );
  await page.setViewportSize({ width: 1360, height: 940 });
  await page.getByLabel("Search servers").fill("worker");
  assert.equal(await btn("demo").count(), 0);
  await page.getByLabel("Search servers").clear();
  await click("demo");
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
  await click("Servers");
  await page
    .locator(".server")
    .filter({ hasText: "cache-01" })
    .getByRole("button", { name: "Schedule", exact: true })
    .click();
  await page.getByLabel("Repeat").selectOption("custom");
  await page.getByLabel(/Minutes/).fill("30");
  assert(!(await page.getByLabel(/Allow Docker/).isChecked()));
  await click("Enable schedule");
  const scheduled = page.locator("article").filter({ hasText: "cache-01" });
  await scheduled.getByText(/Every 30 min/).waitFor();
  await scheduled.getByRole("button", { name: "Pause" }).click();
  await scheduled.getByRole("button", { name: "Resume" }).click();
  await scheduled.getByRole("button", { name: "Pause" }).waitFor();
  await shot("schedules");
  await scheduled.getByRole("button", { name: "Remove" }).click();
  await click("Confirm removal");
  await scheduled.getByText("No schedule").waitFor();
  await click("Alerts");
  await shot("alerts");
  await click("Mark all read");
  await btn("Mark all read").waitFor({ state: "detached" });
  await click("Review changes");
  await page
    .getByText(/example\/web:v1/)
    .first()
    .waitFor();
  await click("Alerts");
  await click("Enable notifications");
  await click("Servers");
  await page.getByLabel("Select web-east").check();
  await page.getByLabel("Select worker-01").check();
  await click("Scan selected");
  await page.getByText("2 scans submitted.").waitFor();
  await page.waitForFunction(() => window.notices.length >= 2, undefined, {
    timeout: 17000,
  });
  await page.waitForFunction(
    () => document.querySelectorAll(".server .state.Complete").length >= 2,
    undefined,
    { timeout: 17000 },
  );
  const notices = await page.evaluate(() => JSON.stringify(window.notices));
  assert(!notices.includes("worker-01") && !notices.includes("web-east"));
  await click("Alerts");
  await click("Turn off");
  await click("Feedback");
  await page.getByLabel("Title").fill("Add sorting");
  await page.getByLabel("Details").fill("IP 192.0.2.1");
  assert(await btn("Review draft").isDisabled());
  await page
    .getByLabel("Details")
    .fill("Let me sort the list by the last scan.");
  await click("Review draft");
  const issue = await page
    .getByRole("link", { name: "Open GitHub issue" })
    .getAttribute("href");
  assert.equal(
    issue,
    "https://github.com/iamvineetupadhyay/InfraDNA/issues/new?template=bug_report.md",
  );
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
    "Inventory",
    "Snapshots",
    "Changes",
    "Exports",
    "Hosts",
    "Servers",
    "Schedules",
    "Alerts",
    "Feedback",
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
