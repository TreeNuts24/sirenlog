import { expect, test, type Page } from "@playwright/test";

const routes = [
  "/",
  "/alerts",
  "/logs",
  "/iocs",
  "/timeline",
  "/detections",
  "/import",
  "/report",
  "/about",
];

async function open(page: Page, path: string) {
  await page.goto(path);
  await page.waitForFunction(() => document.documentElement.dataset.ready === "1");
}

test("routes render, 404 is noindex, and chrome stays in bounds", async ({ page }) => {
  const errors: string[] = [];
  page.on("pageerror", (error) => errors.push(error.message));
  page.on("console", (msg) => {
    if (msg.type() === "error") errors.push(msg.text());
  });
  const width = page.viewportSize()?.width ?? 1280;
  for (const route of routes) {
    await open(page, route);
    await expect(page.locator("h1").first()).toBeVisible();
    const overflow = await page.evaluate(
      () => document.documentElement.scrollWidth <= document.documentElement.clientWidth + 1,
    );
    expect(overflow, route).toBe(true);
  }
  if (width >= 1280 || width <= 375) {
    await open(page, "/");
    await expect(page.getByRole("heading", { name: "Sirenlog" })).toBeVisible();
    await expect(page.getByRole("button", { name: /Start the guided case/ })).toBeVisible();
    await expect(page.getByText("1 Logs come in")).toBeVisible();
    const header = await page.locator(".site-header").boundingBox();
    expect(header?.height ?? 999).toBeLessThanOrEqual(width >= 1025 ? 64 : 100);
    const top = await page.evaluate(() => {
      const box = document.querySelector("[data-tour='queue']")?.getBoundingClientRect();
      return box ? box.top < window.innerHeight : false;
    });
    expect(top).toBe(true);
  }
  await open(page, "/");
  await page.locator(".skip").focus();
  await expect(page.locator(".skip")).toBeFocused();
  await page.locator(".skip").press("Enter");
  await expect(page.locator("#main")).toBeFocused();
  const response = await page.request.get("/no-such-page");
  expect(response.status()).toBe(404);
  await page.goto("/no-such-page");
  await expect(page.locator('meta[name="robots"]')).toHaveAttribute("content", "noindex");
  const robots = await page.request.get("/robots.txt");
  expect(await robots.text()).toContain("https://sirenlog.zighresume.com/sitemap.xml");
  const sitemap = await page.request.get("/sitemap.xml");
  expect(await sitemap.text()).toContain("https://sirenlog.zighresume.com/alerts");
  expect(errors.filter((item) => !/favicon|404/i.test(item))).toEqual([]);
});

test("mobile menu, drawer trap, sort, and triage validation", async ({ page }) => {
  const width = page.viewportSize()?.width ?? 1280;
  await open(page, "/alerts");
  if (width <= 1024) {
    const menu = page.getByRole("button", { name: "Open menu" });
    await menu.click();
    const panel = page.locator("#mobile-menu");
    await expect(panel).toBeVisible();
    const opaque = await panel.evaluate((node) => getComputedStyle(node).backgroundColor);
    expect(opaque).not.toBe("rgba(0, 0, 0, 0)");
    await page.keyboard.press("Escape");
    await expect(panel).toBeHidden();
    await expect(menu).toBeFocused();
  }
  await page.getByRole("button", { name: "A-011" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toBeVisible();
  await expect(page).toHaveURL(/alert=A-011/);
  for (let i = 0; i < 12; i += 1) await page.keyboard.press("Tab");
  const inside = await page.evaluate(() => {
    const dialog = document.querySelector("[role='dialog']");
    return Boolean(dialog && dialog.contains(document.activeElement));
  });
  expect(inside).toBe(true);
  await page.keyboard.press("Shift+Tab");
  const still = await page.evaluate(() => {
    const dialog = document.querySelector("[role='dialog']");
    return Boolean(dialog && dialog.contains(document.activeElement));
  });
  expect(still).toBe(true);
  await page.getByRole("tab", { name: "Evidence" }).click();
  await page.getByRole("tab", { name: "Playbook" }).focus();
  await page.keyboard.press("ArrowRight");
  await expect(page.getByRole("tab", { name: "Triage" })).toBeFocused();
  await page.getByRole("tab", { name: "Triage" }).click();
  await page.getByRole("button", { name: "Close A-011" }).click();
  await expect(page.locator("[role='alert']").first()).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();
  await open(page, "/alerts#A-012");
  await expect(page.getByRole("dialog")).toBeVisible();
  await page.goBack();
  if (width <= 640) {
    await expect(page.locator(".alert-cards li")).toHaveCount(24);
    await expect(page.locator(".alert-table")).toBeHidden();
  } else {
    const idHeader = page.getByRole("columnheader", { name: "ID", exact: true });
    const before = await page.locator("tbody tr td button").first().innerText();
    await idHeader.click();
    await expect(idHeader).toHaveAttribute("aria-sort", "ascending");
    await idHeader.click();
    await expect(idHeader).toHaveAttribute("aria-sort", "descending");
    const after = await page.locator("tbody tr td button").first().innerText();
    expect(after).not.toBe(before);
  }
});

test("import rejects binary text and logs query stays on error", async ({ page }) => {
  await open(page, "/logs");
  const search = page.locator("#search");
  await search.fill("usr:root");
  await expect(page.getByRole("alert")).toContainText(/Unknown field/);
  await search.fill("status:>=400");
  await expect(page.getByRole("alert")).toHaveCount(0);
  const box = await search.evaluate((node) => {
    const input = node as HTMLInputElement;
    return input.scrollWidth <= input.clientWidth + 1;
  });
  expect(box).toBe(true);
  await open(page, "/import");
  await page.getByLabel("Upload a log file").setInputFiles({
    name: "bad.bin",
    mimeType: "application/octet-stream",
    buffer: Buffer.from([104, 101, 108, 108, 111, 0, 119]),
  });
  await expect(page.getByRole("status").last()).toContainText(/binary/i);
});

test("print hides chrome and shows the report", async ({ page }) => {
  await open(page, "/logs");
  await page.emulateMedia({ media: "print" });
  await expect(page.getByRole("heading", { name: "Sirenlog — Triage Report" })).toBeVisible();
  await expect(page.getByText("FICTIONAL – PORTFOLIO DEMONSTRATION")).toBeVisible();
  await expect(page.locator(".site-header")).toBeHidden();
});
