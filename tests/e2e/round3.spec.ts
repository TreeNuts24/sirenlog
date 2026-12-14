import { expect, test, type Page } from "@playwright/test";

async function ready(page: Page, path: string) {
  await page.goto(path);
  await page.waitForFunction(() => document.documentElement.dataset.ready === "1");
}

test("empty report title stays responsive and blocks export", async ({ page }) => {
  await ready(page, "/report");
  const title = page.getByLabel("Title");
  await title.click();
  await page.keyboard.press("Control+A");
  await page.keyboard.press("Backspace");
  await expect(title).toHaveValue("");
  const started = Date.now();
  const marker = await page.evaluate(() => document.title.length);
  expect(Date.now() - started).toBeLessThan(1000);
  expect(marker).toBeGreaterThan(0);
  await expect(page.getByRole("alert")).toContainText("Add a title before exporting.");
  await expect(title).toHaveAttribute("aria-invalid", "true");
  const download = page.getByRole("button", { name: "Download Markdown" });
  await expect(download).toBeDisabled();
  await download.click({ force: true });
  await expect(page.getByRole("alert")).toContainText("Add a title before exporting.");
  await title.fill("Case notes");
  await expect(download).toBeEnabled();
  await expect(page.getByRole("alert")).toHaveCount(0);
});

test("auto firewall CSV and web.log import", async ({ page }) => {
  await ready(page, "/import");
  const header = "time,action,src,dst,proto,sport,dport,bytes_out,bytes_in";
  const rows = Array.from({ length: 20 }, (_, index) => {
    const second = String(index).padStart(2, "0");
    return `2026-11-17T04:00:${second}Z,BLOCK,203.0.113.45,10.20.0.5,TCP,40000,${index + 1},100,0`;
  });
  await page.getByLabel("Upload a log file").setInputFiles({
    name: "firewall.csv",
    mimeType: "text/csv",
    buffer: Buffer.from(`${header}\n${rows.join("\n")}\n`),
  });
  await expect(page.getByRole("status").last()).toContainText("20 events");
  await expect(page.getByRole("status").last()).toContainText("20 firewall");
  await expect(page.getByRole("status").last()).toContainText("1 alert");
  const web = [
    '198.51.100.23 - - [17/Nov/2026:02:00:01 +0000] "GET /MALFORMED HTTP/1.1" 400 10 "-" "ua"',
  ];
  while (web.length < 32) {
    web.push(
      `198.51.100.23 - - [17/Nov/2026:02:00:${String(web.length).padStart(2, "0")} +0000] "GET /ok HTTP/1.1" 200 10 "-" "ua"`,
    );
  }
  await page.getByLabel("Upload a log file").setInputFiles({
    name: "web.log",
    mimeType: "text/plain",
    buffer: Buffer.from(`${web.join("\n")}\n`),
  });
  await expect(page.getByRole("status").last()).toContainText("32 events");
  await ready(page, "/logs?source=imported&q=status%3A400");
  await expect(page.getByText("1 event matches")).toBeVisible();
});

test("invalid detection numbers do not retune", async ({ page }) => {
  await ready(page, "/detections");
  const slider = page.getByLabel("Failed logins", { exact: true });
  const before = await slider.inputValue();
  const input = page.getByLabel("Failed logins number");
  for (const value of ["99999", "5.5", "-5", "05"]) {
    await input.fill(value);
    await input.press("Tab");
    await expect(slider).toHaveValue(before);
    await expect(page.getByText("Now fires 24 alerts")).toBeVisible();
    await expect(page.locator("[role='alert']").first()).toBeVisible();
  }
  await expect(page.getByText("A-025")).toHaveCount(0);
});

test("log header sticks under the site header and row 1 stays clickable", async ({ page }) => {
  await ready(page, "/logs");
  const row = page.getByLabel("Log results").locator("tbody tr").first();
  const header = page.getByLabel("Log results").locator("th").nth(1);
  const placed = await page.evaluate(() => {
    const head = document.querySelector("[aria-label='Log results'] th");
    const body = document.querySelector("[aria-label='Log results'] tbody tr");
    if (!head || !body) return false;
    return body.getBoundingClientRect().top >= head.getBoundingClientRect().bottom - 1;
  });
  expect(placed).toBe(true);
  await row.getByRole("button").click();
  await expect(page.getByRole("dialog")).toBeVisible();
  await page.keyboard.press("Escape");
  await page.evaluate(() => window.scrollTo(0, 700));
  await expect
    .poll(async () => {
      const top = await header.evaluate((node) => node.getBoundingClientRect().top);
      return Math.abs(top - 56) <= 2;
    })
    .toBe(true);
});

test("histogram drag and shift-arrow select a range", async ({ page }) => {
  await ready(page, "/logs");
  const bar = (hour: string) =>
    page.getByRole("button", { name: new RegExp(`2026-11-17 ${hour}:00:00`) });
  const start = bar("01");
  await start.evaluate((node) => {
    node.scrollIntoView({ block: "center", inline: "nearest" });
    const scroller = node.parentElement;
    if (scroller) scroller.scrollLeft = (node as HTMLElement).offsetLeft;
  });
  const fromBox = await start.boundingBox();
  const toBox = await bar("05").boundingBox();
  expect(fromBox).toBeTruthy();
  expect(toBox).toBeTruthy();
  await page.mouse.move((fromBox?.x ?? 0) + (fromBox?.width ?? 0) / 2, (fromBox?.y ?? 0) + 8);
  await page.mouse.down();
  await page.mouse.move((toBox?.x ?? 0) + (toBox?.width ?? 0) / 2, (toBox?.y ?? 0) + 8, {
    steps: 12,
  });
  await page.mouse.up();
  await expect(page).toHaveURL(/from=2026-11-17T01%3A00%3A00\.000Z/);
  await expect(page).toHaveURL(/to=2026-11-17T05%3A59%3A59\.000Z/);
  const count = await page
    .getByText(/\d+ events? match/)
    .first()
    .innerText();
  const sum = await page.evaluate(() => {
    const buttons = [...document.querySelectorAll(".hour-bar")];
    return buttons
      .filter((node) => /2026-11-17 0[1-5]:00:00/.test(node.getAttribute("aria-label") ?? ""))
      .reduce(
        (total, node) => total + Number((node.getAttribute("aria-label") ?? "").split(" ")[0]),
        0,
      );
  });
  expect(count).toContain(String(sum));
  await start.click();
  await expect(page).toHaveURL(/to=2026-11-17T01%3A59%3A59\.000Z/);
  await page.keyboard.press("Shift+ArrowRight");
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/from=2026-11-17T01%3A00%3A00\.000Z/);
  await expect(page).not.toHaveURL(/to=2026-11-17T01%3A59%3A59\.000Z/);
});

test("saved search rename persists", async ({ page }) => {
  await ready(page, "/logs");
  await page.getByLabel("Query").fill("ip:203.0.113.45");
  await page.getByLabel("Saved search name").fill("Atk");
  await page.getByRole("button", { name: "Save search" }).click();
  await page.getByRole("button", { name: "Rename Atk" }).click();
  const field = page.getByLabel("Rename Atk");
  await expect(page.getByRole("button", { name: "Atk", exact: true })).toHaveCount(0);
  await field.fill("Nope");
  await field.press("Escape");
  await expect(page.getByRole("button", { name: "Atk", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Rename Atk" }).click();
  await page.getByLabel("Rename Atk").fill("Attacker");
  await page.getByLabel("Rename Atk").press("Enter");
  await expect(page.getByRole("button", { name: "Attacker", exact: true })).toBeVisible();
  await page.reload();
  await page.waitForFunction(() => document.documentElement.dataset.ready === "1");
  await expect(page.getByRole("button", { name: "Attacker", exact: true })).toBeVisible();
});

test("malformed web request imports and the chart focus follows", async ({ page }) => {
  await ready(page, "/import");
  const lines = Array.from({ length: 31 }, (_, index) => {
    const second = String(index).padStart(2, "0");
    return `198.51.100.23 - - [17/Nov/2026:02:00:${second} +0000] "GET /ok HTTP/1.1" 200 10 "-" "ua"`;
  });
  lines.push('198.51.100.70 - - [20/Nov/2026:05:01:01 +0000] "MALFORMED" 400 0 "-" "-"');
  await page.getByLabel("Upload a log file").setInputFiles({
    name: "web.log",
    mimeType: "text/plain",
    buffer: Buffer.from(`${lines.join("\n")}\n`),
  });
  const notice = page.getByRole("status").last();
  await expect(notice).toContainText("32 events");
  await expect(notice).toContainText("32 web");
  await expect(notice).toContainText("0 unparsed");
  await ready(page, "/logs?source=imported&q=status%3A400");
  await expect(page.getByText("1 event matches")).toBeVisible();
});

test("histogram arrows move focus and phone logs stay in frame", async ({ page }) => {
  await ready(page, "/logs");
  const focus = await page.evaluate(() => {
    const bars = [...document.querySelectorAll<HTMLElement>(".hour-bar")];
    return {
      chartTab: document.querySelector<HTMLElement>("[aria-label='Events over time chart']")
        ?.tabIndex,
      one: bars.filter((node) => node.tabIndex === 0).length,
    };
  });
  expect(focus.chartTab).toBe(-1);
  expect(focus.one).toBe(1);
  await page.locator(".hour-bar").first().focus();
  await page.keyboard.press("ArrowRight");
  await page.keyboard.press("ArrowRight");
  await page.keyboard.press("ArrowRight");
  await expect
    .poll(() => page.evaluate(() => document.activeElement?.getAttribute("aria-label") ?? ""))
    .toContain("11:00:00");
  await page.getByRole("button", { name: /2026-11-17 01:00:00/ }).click();
  await page.keyboard.press("Shift+ArrowRight");
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/from=2026-11-17T01%3A00%3A00\.000Z/);
  await expect(page).toHaveURL(/to=2026-11-17T02%3A59%3A59\.000Z/);
  const layout = await page.evaluate(() => {
    const time = document.querySelector(".clock-time");
    const host = document.querySelector("[aria-label='Log results'] tbody td[title]");
    const bar = document.querySelector<HTMLElement>(".source-tabs [role='tablist']");
    const tabs = [...(bar?.querySelectorAll<HTMLElement>("[role='tab']") ?? [])];
    const hostStyle = host ? getComputedStyle(host) : null;
    const parent = bar?.getBoundingClientRect();
    const visible = tabs.every((tab) => {
      const box = tab.getBoundingClientRect();
      return (
        !!parent &&
        box.width > 0 &&
        box.left >= parent.left - 1 &&
        box.right <= parent.right + 1 &&
        box.top >= parent.top - 1 &&
        box.bottom <= parent.bottom + 1
      );
    });
    return {
      timeRects: time ? time.getClientRects().length : 0,
      hostTitle: host?.getAttribute("title") ?? "",
      hostFit:
        !!host &&
        (host.scrollWidth <= host.clientWidth + 1 || hostStyle?.textOverflow === "ellipsis"),
      scroll: bar ? bar.scrollWidth <= bar.clientWidth + 1 : false,
      imported: tabs.some((tab) => tab.textContent === "Imported"),
      visible,
    };
  });
  expect(layout.timeRects).toBe(1);
  expect(layout.hostTitle.length).toBeGreaterThan(0);
  expect(layout.hostFit).toBe(true);
  expect(layout.scroll).toBe(true);
  expect(layout.imported).toBe(true);
  expect(layout.visible).toBe(true);
});

test("log time is full on a wide screen and compact on a phone", async ({ page }) => {
  const width = page.viewportSize()?.width ?? 0;
  await ready(page, "/logs");
  const cell = page.locator("[aria-label='Log results'] tbody tr").first().locator(".clock-time");
  if (width >= 641) {
    await expect(cell).toHaveText("2026-11-16 08:00:00 UTC");
    return;
  }
  await expect(cell).toHaveText("08:00:00");
  const box = await cell.evaluate((node) => {
    const parent = node.parentElement;
    return {
      lines: node.getClientRects().length,
      title: parent?.getAttribute("title") ?? "",
    };
  });
  expect(box.lines).toBe(1);
  expect(box.title).toBe("2026-11-16 08:00:00 UTC");
  const fit = await page
    .locator(".source-tabs [role='tablist']")
    .evaluate((node) => node.scrollWidth <= node.clientWidth + 1);
  expect(fit).toBe(true);
});

test.describe("local clock zone", () => {
  test.use({ timezoneId: "America/Chicago" });
  test("wide log time ends in CST", async ({ page }) => {
    const width = page.viewportSize()?.width ?? 0;
    test.skip(width < 641);
    await ready(page, "/logs");
    await page.getByRole("button", { name: "UTC", exact: true }).click();
    await expect(
      page.locator("[aria-label='Log results'] tbody tr").first().locator(".clock-time"),
    ).toHaveText(/CST$/);
  });
});

test("focusing a histogram bar sets the keyboard cursor", async ({ page }) => {
  await ready(page, "/logs");
  await page.getByRole("button", { name: /2026-11-17 01:00:00/ }).focus();
  await page.keyboard.press("Shift+ArrowRight");
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/from=2026-11-17T01%3A00%3A00\.000Z/);
  await expect(page).toHaveURL(/to=2026-11-17T02%3A59%3A59\.000Z/);
});

test("timeline markers are at least 24px", async ({ page }) => {
  await ready(page, "/timeline");
  const tiny = await page.locator("main").evaluate((main) => {
    const bad: string[] = [];
    for (const node of main.querySelectorAll("a, button")) {
      const style = getComputedStyle(node);
      if (style.display === "none" || style.visibility === "hidden") continue;
      const box = node.getBoundingClientRect();
      if (box.width < 1 || box.height < 1) continue;
      if (box.width < 24 || box.height < 24) {
        const name = node.getAttribute("aria-label") || node.textContent || node.tagName;
        bad.push(`${Math.round(box.width)}x${Math.round(box.height)} ${name}`.slice(0, 80));
      }
    }
    return bad;
  });
  expect(tiny, tiny.join("\n")).toEqual([]);
});

test("timeline marker clicks open that alert", async ({ page }) => {
  test.setTimeout(180_000);
  await ready(page, "/timeline");
  await page.waitForFunction(() => {
    const tracks = [...document.querySelectorAll("[data-lane-track]")];
    return tracks.length > 0 && tracks.every((node) => node.getAttribute("data-laid") === "1");
  });
  const bars = page.locator("button.lane-bar");
  await expect(bars).toHaveCount(57);
  const covered = await page.evaluate(() => {
    const bad: string[] = [];
    for (const node of document.querySelectorAll<HTMLElement>("button.lane-bar")) {
      node.scrollIntoView({ block: "center", inline: "nearest" });
      const box = node.getBoundingClientRect();
      const hit = document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2);
      const name = node.getAttribute("aria-label") ?? "";
      if (box.width < 24 || box.height < 24)
        bad.push(`small ${Math.round(box.width)}x${Math.round(box.height)} ${name}`);
      else if (hit !== node)
        bad.push(
          `${name} -> ${hit instanceof Element ? hit.getAttribute("aria-label") || hit.tagName : "none"}`,
        );
    }
    return bad;
  });
  expect(covered, covered.join("\n")).toEqual([]);
  const labels = await bars.evaluateAll((nodes) =>
    nodes.map((node) => node.getAttribute("aria-label") ?? ""),
  );
  const title = page.locator("#drawer-title");
  for (let index = 0; index < labels.length; index += 1) {
    await bars.nth(index).click();
    await expect(title).toHaveText(new RegExp(`^${labels[index]} ·`));
    await page.getByRole("dialog").getByRole("button", { name: "Close" }).click();
    await expect(title).toHaveCount(0);
  }
});

test("empty file says nothing to import", async ({ page }) => {
  await ready(page, "/import");
  await page.getByLabel("Upload a log file").setInputFiles({
    name: "empty.log",
    mimeType: "text/plain",
    buffer: Buffer.from(""),
  });
  await expect(page.getByText("Nothing to import.")).toBeVisible();
  await expect(page.getByText(/0 events/)).toHaveCount(0);
});

test("log targets are at least 24px", async ({ page }) => {
  for (const path of ["/logs", "/logs?log=auth-251"]) {
    await ready(page, path);
    if (path.includes("log=")) await expect(page.getByRole("dialog")).toBeVisible();
    const tiny = await page.evaluate(() => {
      const nodes = [
        ...document.querySelectorAll("a, button, input, select, textarea, [role='tab']"),
      ];
      const bad: string[] = [];
      for (const node of nodes) {
        const style = getComputedStyle(node);
        if (style.display === "none" || style.visibility === "hidden") continue;
        const box = node.getBoundingClientRect();
        if (box.width < 1 || box.height < 1) continue;
        if (box.width < 24 || box.height < 24) {
          const name = node.getAttribute("aria-label") || node.textContent || node.tagName;
          bad.push(`${Math.round(box.width)}x${Math.round(box.height)} ${name}`.slice(0, 80));
        }
      }
      return bad;
    });
    expect(tiny, tiny.join("\n")).toEqual([]);
  }
});
