import { expect, test, type Page } from "@playwright/test";

async function ready(page: Page, path: string) {
  await page.goto(path);
  await page.waitForFunction(() => document.documentElement.dataset.ready === "1");
}

test("print output is only the report", async ({ page }) => {
  test.skip((page.viewportSize()?.width ?? 0) !== 1280, "print check runs at 1280");
  await page.addInitScript(() => {
    localStorage.setItem("sirenlog.theme", "dark");
  });
  for (const path of ["/logs", "/iocs", "/alerts?alert=A-011"]) {
    await ready(page, path);
    await page.evaluate(() => document.documentElement.setAttribute("data-theme", "dark"));
    await page.emulateMedia({ media: "print" });
    await expect(page.getByRole("heading", { name: "Sirenlog — Triage Report" })).toBeVisible();
    await expect(page.getByText("FICTIONAL – PORTFOLIO DEMONSTRATION")).toBeVisible();
    await expect(page.locator(".skip")).toBeHidden();
    await expect(page.locator("main")).toBeHidden();
    await expect(page.locator(".site-header")).toBeHidden();
    const bg = await page.evaluate(() => getComputedStyle(document.body).backgroundColor);
    expect(bg).toBe("rgb(255, 255, 255)");
    await page.emulateMedia({ media: "screen" });
  }
});

test("guided tour changes route and evidence filter matches the alert", async ({ page }) => {
  test.skip((page.viewportSize()?.width ?? 0) !== 1280, "tour check runs at 1280");
  await ready(page, "/");
  await page.getByRole("button", { name: /Start the guided case/ }).click();
  const next = page.getByRole("complementary", { name: "Guided case" }).getByRole("button", {
    name: "Next",
  });
  await next.click();
  await expect(page).toHaveURL(/alert=A-011/);
  await next.click();
  await next.click();
  await next.click();
  await expect(page).toHaveURL(/\/logs/);
  await expect(page).toHaveURL(/ip:203\.0\.113\.45|ip%3A203/);
  await next.click();
  await expect(page).toHaveURL(/\/iocs/);
  await next.click();
  await next.click();
  await expect(page).toHaveURL(/\/timeline/);
  await expect(page.getByRole("link", { name: "Check my triage" })).toBeVisible();
  await expect(page.getByRole("link", { name: "Try your own logs" })).toBeVisible();
  await page.getByRole("button", { name: "Finish" }).click();
  await page.evaluate(() => {
    const raw = localStorage.getItem("sirenlog.v1");
    if (!raw) return;
    const parsed = JSON.parse(raw) as { tour?: number | null };
    parsed.tour = null;
    localStorage.setItem("sirenlog.v1", JSON.stringify(parsed));
  });
  await ready(page, "/logs?evidence=A-018");
  await expect(page.getByText("Evidence for A-018")).toBeVisible();
  const count = await page.getByLabel("Log results").locator("tbody tr").count();
  await ready(page, "/alerts?alert=A-018");
  const events = await page
    .getByRole("dialog")
    .getByText(/\d+ events?\./)
    .textContent();
  const match = /(\d+) events?/.exec(events ?? "");
  expect(count).toBe(Number(match?.[1]));
});
