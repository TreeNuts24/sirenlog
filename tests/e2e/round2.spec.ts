import { expect, test, type Page } from "@playwright/test";
import { pdfPages, pdfText } from "./pdf-text";

async function ready(page: Page, path: string) {
  await page.goto(path);
  await page.waitForFunction(() => document.documentElement.dataset.ready === "1");
}

test("keyboard tour finishes without covering the target", async ({ page }) => {
  const width = page.viewportSize()?.width ?? 0;
  test.skip(width !== 1280 && width !== 375);
  await page.addInitScript(() => {
    localStorage.setItem("sirenlog.v1", JSON.stringify({ version: 1, tour: null }));
  });
  await ready(page, "/");
  await page.getByRole("button", { name: /Start the guided case/ }).click();
  const titles = [
    "What you are looking at",
    "Open the top alert",
    "Read the evidence",
    "Playbook",
    "Pivot in the logs",
    "Flag indicators",
    "Decide",
    "Timeline and report",
  ];
  for (const title of titles) {
    const card = page.getByRole("complementary", { name: "Guided case" });
    await expect(card).toContainText(title);
    await expect(page.locator(".tour-target")).toHaveAttribute("aria-describedby", "tour-card");
    await expect
      .poll(async () =>
        page.evaluate(() => {
          const target = document.querySelector(".tour-target");
          const coach = document.getElementById("tour-card");
          if (!target || !coach) return true;
          const a = target.getBoundingClientRect();
          const b = coach.getBoundingClientRect();
          return a.left < b.right && a.right > b.left && a.top < b.bottom && a.bottom > b.top;
        }),
      )
      .toBe(false);
    if (title === "Read the evidence")
      await expect(page.getByRole("tab", { name: "Evidence" })).toHaveAttribute(
        "aria-selected",
        "true",
      );
    if (title === "Playbook")
      await expect(page.getByRole("tab", { name: "Playbook" })).toHaveAttribute(
        "aria-selected",
        "true",
      );
    await page.keyboard.press("Alt+N");
  }
  await expect(page.getByRole("complementary", { name: "Guided case" })).toHaveCount(0);
});

test("full report pdf is short, white, and contains the triage", async ({ page }) => {
  test.setTimeout(120_000);
  const width = page.viewportSize()?.width ?? 0;
  test.skip(width !== 1280);
  await page.addInitScript(() => {
    localStorage.setItem("sirenlog.theme", "dark");
  });
  await ready(page, "/alerts?alert=A-011");
  await page.evaluate(() => document.documentElement.setAttribute("data-theme", "dark"));
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("tab", { name: "Triage" }).click();
  await dialog.getByLabel("Verdict").selectOption("true_positive");
  await dialog.getByLabel("Note").fill("contained the bastion host");
  await page.waitForFunction(() =>
    (localStorage.getItem("sirenlog.v1") ?? "").includes("contained the bastion host"),
  );
  await ready(page, "/iocs?q=203.0.113.45");
  await page.getByLabel("Tag 203.0.113.45").selectOption("malicious");
  await page.waitForFunction(() =>
    (localStorage.getItem("sirenlog.v1") ?? "").includes("malicious"),
  );
  for (const path of ["/logs", "/iocs", "/alerts?alert=A-011"]) {
    await ready(page, path);
    await page.evaluate(() => document.documentElement.setAttribute("data-theme", "dark"));
    await page.emulateMedia({ media: "print" });
    await expect(page.getByRole("heading", { name: "True positive evidence" })).toBeVisible();
    await expect(page.getByText("contained the bastion host")).toBeVisible();
    await expect(page.getByText("203.0.113.45 malicious")).toBeVisible();
    for (const heading of [
      "Executive summary",
      "Incident narrative",
      "Alerts",
      "Notes",
      "Flagged indicators",
      "Timeline",
      "ATT&CK",
      "Recommendations",
      "Appendix",
    ]) {
      await expect(page.getByRole("heading", { name: heading })).toBeVisible();
    }
    const colors = await page.evaluate(() => ({
      html: getComputedStyle(document.documentElement).backgroundColor,
      body: getComputedStyle(document.body).backgroundColor,
    }));
    expect(colors.html).toBe("rgb(255, 255, 255)");
    expect(colors.body).toBe("rgb(255, 255, 255)");
    const pdf = await page.pdf({ format: "Letter", printBackground: true });
    expect(pdfPages(pdf)).toBeLessThanOrEqual(6);
    const text = pdfText(pdf);
    expect(text).toContain("contained the bastion host");
    expect(text).toContain("A-011");
    expect(text).toContain("203.0.113.45 malicious");
    expect(text).toContain("True positive");
    expect(text).not.toContain("see the on-screen report");
    await page.emulateMedia({ media: "screen" });
  }
  await ready(page, "/report");
  await page.getByRole("radio", { name: /Executive summary/ }).check();
  await page.emulateMedia({ media: "print" });
  const executive = await page.pdf({ format: "Letter", printBackground: true });
  expect(pdfPages(executive)).toBe(1);
  expect(pdfText(executive)).toContain("Executive summary");
});

test("custom range, invalid source, sticky row, and histogram", async ({ page }) => {
  const width = page.viewportSize()?.width ?? 0;
  test.skip(width !== 1280 && width !== 375);
  await ready(page, "/logs");
  const all = await page.getByText(/\d+ events? match/).innerText();
  await ready(page, "/logs?source=nope");
  await expect(page.getByText(/\d+ events? match/)).toHaveText(all);
  await page.getByRole("button", { name: "Custom" }).click();
  await page.getByLabel("From UTC").fill("2026-11-17T04:00");
  await page.getByLabel("To UTC").fill("2026-11-17T03:00");
  await expect(page.getByRole("alert")).toContainText("To must be after From");
  await page.getByLabel("From UTC").fill("2026-11-17T03:00");
  await page.getByLabel("To UTC").fill("2026-11-17T04:00");
  await expect(page.getByRole("alert")).toHaveCount(0);
  await expect(page).toHaveURL(/from=2026-11-17T03%3A00%3A00\.000Z/);
  const custom = await page.getByText(/\d+ events? match/).innerText();
  await ready(page, "/logs?from=2026-11-17T03:00:00.000Z&to=2026-11-17T04:00:00.000Z");
  await expect(page.getByText(/\d+ events? match/)).toHaveText(custom);
  expect(custom).toContain("359");
  const scroller = page.getByLabel("Log results");
  await scroller.evaluate((node) => {
    node.scrollTop = 80;
  });
  const clear = await page.evaluate(() => {
    const root = document.querySelector("[aria-label='Log results']");
    const header = root?.querySelector("th");
    const row = root?.querySelector("tbody tr");
    if (!header || !row) return false;
    return row.getBoundingClientRect().top >= header.getBoundingClientRect().bottom - 1;
  });
  expect(clear).toBe(true);
  await page.getByLabel("Log results").locator("tbody tr").first().getByRole("button").click();
  await expect(page.getByRole("dialog")).toBeVisible();
  await page.keyboard.press("Escape");
  const bar = page.locator(".hour-bar").first();
  const box = await bar.boundingBox();
  expect(box?.width ?? 0).toBeGreaterThanOrEqual(24);
  expect(box?.height ?? 0).toBeGreaterThanOrEqual(24);
});

test("narrow alerts are cards and detections ignore bad numbers", async ({ page }) => {
  const width = page.viewportSize()?.width ?? 0;
  test.skip(width !== 375 && width !== 1280);
  if (width === 375) {
    await ready(page, "/alerts");
    await expect(page.locator(".alert-cards li")).toHaveCount(24);
    await expect(page.locator(".alert-table")).toBeHidden();
    await expect(page.getByRole("button", { name: "A-011" })).toBeVisible();
  }
  await ready(page, "/detections");
  const input = page.getByLabel(/number/).first();
  await input.fill("99999");
  await expect(page.getByText("Now fires 24 alerts")).toBeVisible();
  await input.fill("5.5");
  await expect(page.getByText("Now fires 24 alerts")).toBeVisible();
});

test("one canonical tag survives navigation", async ({ page }) => {
  const width = page.viewportSize()?.width ?? 0;
  test.skip(width !== 1280);
  await ready(page, "/logs");
  await expect(page.locator('link[rel="canonical"]')).toHaveCount(1);
  await expect(page.locator('link[rel="canonical"]')).toHaveAttribute(
    "href",
    "https://sirenlog.zighresume.com/logs",
  );
  await page.getByRole("link", { name: "Alerts", exact: true }).click();
  await expect(page).toHaveURL(/\/alerts/);
  await expect(page.locator('link[rel="canonical"]')).toHaveCount(1);
  await expect(page.locator('link[rel="canonical"]')).toHaveAttribute(
    "href",
    "https://sirenlog.zighresume.com/alerts",
  );
});

test("timeline lane, report preview, and mixed import", async ({ page }) => {
  const width = page.viewportSize()?.width ?? 0;
  test.skip(width !== 1280);
  await ready(page, "/timeline");
  await expect(page.locator(".lane-label", { hasText: "198.51.100.23" })).toHaveCount(1);
  await page.locator(".lane-bar").first().click();
  await expect(page.getByRole("dialog")).toBeVisible();
  await page.keyboard.press("Escape");
  await ready(page, "/report");
  await expect(page.getByLabel("Case ID")).toHaveValue("LS-2026-0042");
  await expect(page.getByRole("checkbox", { name: "Include scorecard" })).not.toBeChecked();
  await expect(page.getByRole("heading", { name: "Sirenlog — Triage Report" })).toBeVisible();
  await ready(page, "/import");
  await page.getByLabel("Upload a log file").setInputFiles("public/samples/mixed.log");
  await expect(page.getByRole("status").last()).toContainText(/auth/);
  await expect(page.getByRole("status").last()).toContainText(/web/);
  await expect(page.getByRole("status").last()).toContainText(/unparsed line/);
});

test("incidents, saved searches, local zone, import, and drawer links", async ({ page }) => {
  const width = page.viewportSize()?.width ?? 0;
  test.skip(width !== 1280 && width !== 375);
  await ready(page, "/alerts?view=incidents");
  await expect(page.locator("p", { hasText: /\d+ incidents shown/ })).toBeVisible();
  await expect(page.getByLabel("Search", { exact: true })).toHaveCount(0);
  await expect(page.getByLabel("Tactic")).toHaveCount(0);
  await page.getByRole("button", { name: /INC-1/ }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByLabel("Status for INC-1")).toBeVisible();
  await expect(dialog.getByLabel("Verdict for INC-1")).toBeVisible();
  await expect(dialog.getByLabel("Note for INC-1")).toBeVisible();
  const link = dialog.locator("a.drawer-link").first();
  await expect(link).toBeVisible();
  const linkBox = await link.boundingBox();
  expect(linkBox?.height ?? 0).toBeGreaterThanOrEqual(width <= 1024 ? 44 : 24);
  await ready(page, "/alerts");
  await expect(page.getByLabel("Tactic")).toBeVisible();
  await expect(page.getByLabel("Technique")).toBeVisible();
  await expect(page.getByLabel("Source")).toBeVisible();
  await expect(page.getByLabel("Has note")).toBeVisible();
  await expect(page.getByRole("button", { name: /critical \d+/ })).toBeVisible();
  await ready(page, "/logs");
  await page.getByLabel("Query").fill("ip:10.20.9.9");
  await page.getByLabel("Saved search name").fill("edge allow");
  await page.getByRole("button", { name: "Save search" }).click();
  await expect(page.getByRole("button", { name: "Delete saved search: edge allow" })).toBeVisible();
  await expect(page.getByLabel("Rename edge allow")).toBeVisible();
  await expect(page.getByLabel("Events over time chart")).toContainText(/2026-11-1/);
  await expect(page.getByLabel("Events over time chart")).toContainText("Times are UTC.");
  await page.getByRole("button", { name: "UTC", exact: true }).click();
  await expect(page.getByLabel("Events over time chart")).toContainText(
    /Times are local \([A-Z0-9+-]+\)/,
  );
  const chart = page.getByLabel("Events over time chart").locator("div.flex");
  const box = await chart.boundingBox();
  if (box) {
    await page.mouse.move(box.x + 8, box.y + box.height / 2);
    await page.mouse.down();
    await page.mouse.move(box.x + Math.min(box.width - 8, 96), box.y + box.height / 2);
    await page.mouse.up();
    await expect(page).toHaveURL(/from=/);
  }
  await expect(page.getByLabel("Manual severity")).toBeVisible();
  await expect(page.getByLabel("Manual note")).toBeVisible();
  await ready(page, "/iocs?ioc=ip%7C203.0.113.45");
  await expect(page.getByRole("heading", { name: "Top paths" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Top users" })).toBeVisible();
  await expect(page.getByRole("dialog")).toContainText(/2026-11-17 \d{2}:\d{2}:\d{2} UTC/);
  await ready(page, "/import");
  await page.getByRole("button", { name: "Run import" }).click();
  await expect(page.getByText("Nothing to import.")).toBeVisible();
  await expect(page.getByLabel("Choose triage file")).toBeAttached();
  await expect(page.getByLabel("Year")).toBeVisible();
  await expect(page.getByLabel("Timezone")).toBeVisible();
});
