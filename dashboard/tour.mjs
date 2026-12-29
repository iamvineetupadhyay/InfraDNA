// Record only the in-process synthetic lab started by tests/browser.py.
import { chromium } from "playwright";
const browser = await chromium.launch({
  channel: process.platform === "win32" ? "chrome" : undefined,
});
const size = { width: 1280, height: 900 };
const page = await browser.newPage({
  viewport: size,
  recordVideo: { dir: ".demo/recordings", size },
});
const video = page.video();
const click = async (name) =>
  page.getByRole("button", { name, exact: true }).click();
const pause = () => page.waitForTimeout(2600);
try {
  await page.goto(process.env.LAB_URL + "#session=" + process.env.LAB_TOKEN);
  await click("demo");
  await page.getByText("Collector results").waitFor();
  await pause();
  await click("Infrastructure map");
  await page.locator(".react-flow__node").first().waitFor();
  await pause();
  await page
    .locator(".react-flow__node")
    .filter({ hasText: "web" })
    .first()
    .click();
  await page.locator("aside").scrollIntoViewIfNeeded();
  await pause();
  await page.evaluate(() => window.scrollTo(0, 0));
  await click("Inventory");
  await page
    .getByLabel("Search inventory")
    .pressSequentially("example/web", { delay: 100 });
  await page.locator("summary").first().click();
  await pause();
  await click("Changes");
  await page
    .getByText(/example\/web:v1/)
    .first()
    .waitFor();
  await pause();
  await click("Exports");
  await pause();
  await page.close();
  await video.saveAs("docs/demo.webm");
} finally {
  await browser.close();
}
