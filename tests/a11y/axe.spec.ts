import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";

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

async function axe(page: import("@playwright/test").Page) {
  const result = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
    .analyze();
  expect(result.violations, JSON.stringify(result.violations.map((item) => item.id))).toEqual([]);
}

test("axe on routes in light and dark", async ({ page }) => {
  const width = page.viewportSize()?.width ?? 1280;
  test.skip(width !== 375 && width !== 1280, "axe runs at 375 and 1280");
  for (const theme of ["light", "dark"] as const) {
    await page.addInitScript((choice) => {
      localStorage.setItem("sirenlog.theme", choice);
      const raw = localStorage.getItem("sirenlog.v1");
      const parsed = raw ? (JSON.parse(raw) as Record<string, unknown>) : { version: 1 };
      parsed.version = 1;
      parsed.theme = choice;
      parsed.tour = null;
      localStorage.setItem("sirenlog.v1", JSON.stringify(parsed));
    }, theme);
    for (const route of routes) {
      await page.goto(route);
      await page.waitForFunction(() => document.documentElement.dataset.ready === "1");
      await page.evaluate((choice) => {
        document.documentElement.setAttribute("data-theme", choice);
      }, theme);
      await axe(page);
    }
    await page.goto("/alerts?alert=A-011");
    await expect(page.getByRole("dialog")).toBeVisible();
    await axe(page);
    await page.goto("/alerts?alert=missing");
    await axe(page);
    await page.goto("/");
    await page.waitForFunction(() => document.documentElement.dataset.ready === "1");
    await page.getByRole("button", { name: /Start the guided case/ }).click();
    await expect(page.getByRole("complementary", { name: "Guided case" })).toBeVisible();
    await axe(page);
    await page.keyboard.press("Alt+N");
    await page.keyboard.press("Alt+N");
    await expect(page.getByRole("tab", { name: "Evidence" })).toHaveAttribute(
      "aria-selected",
      "true",
    );
    await axe(page);
    await page.goto("/alerts?view=incidents&alert=INC-1");
    await page.waitForFunction(() => document.documentElement.dataset.ready === "1");
    await expect(page.getByRole("dialog")).toBeVisible();
    await axe(page);
    await page.goto("/report");
    await page.waitForFunction(() => document.documentElement.dataset.ready === "1");
    await page.emulateMedia({ media: "print" });
    await expect(page.getByRole("heading", { name: "Executive summary" })).toBeVisible();
    await axe(page);
    await page.emulateMedia({ media: "screen" });
    const title = page.getByLabel("Title");
    await title.click();
    await page.keyboard.press("Control+A");
    await page.keyboard.press("Backspace");
    await expect(page.getByText("Add a title before exporting.")).toBeVisible();
    await axe(page);
  }
});
