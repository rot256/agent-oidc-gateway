// Run TestGenerate*Previews with STATUSPAGE_PREVIEW_DIR set first. From
// that directory run this file with playwright-core on NODE_PATH. Supply
// DESIGN_DIR (the offline boards) and BASE_CSS (the original stylesheet)
// to compare the matching approval fixture with the design at each width.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { chromium } = require("playwright-core");
const { DESIGN_DIR, BASE_CSS, CHROMIUM } = process.env;
const pages = ["Main", "Intent", "Intent-permissions", "Replace", "Approved", "Declined", "agents-collapsed",
  "agents-expanded", "Credentials", "Log", "Login"];
const widths = [1280, 390, 360];

function reference(scheme) {
  const read = file => fs.readFileSync(path.join(DESIGN_DIR, file), "utf8");
  const board = read((scheme === "light" ? "Main" : "Approve-dark") + ".dc.html");
  const theme = read(fs.readdirSync(DESIGN_DIR).find(name => /^theme-.*css$/.test(name)));
  const fonts = fs.readFileSync("static/style.css", "utf8").match(/@font-face[^}]+}/g).join("\n");
  // The design runtime is unavailable offline. Select the non-editing
  // state and substitute only the fixture values, leaving board CSS intact.
  return board.split("</x-dc>")[0]
    .replace(/<link[^>]+>|<script.*?<\/script>/gs, "")
    .replace(/<\/?(?:x-dc|helmet)>/g, "")
    .replace("<head>", '<head><meta name="viewport" content="width=device-width, initial-scale=1"><style>' +
      fs.readFileSync(BASE_CSS, "utf8") + fonts + theme + "</style>")
    .replace(/{{ themeClass }}/g, "theme-" + scheme)
    .replace(/<sc-if value="{{ (?:editing|isEditing)[^}]* }}">.*?<\/sc-if>/gs, "")
    .replace(/<\/?sc-if[^>]*>/g, "")
    .replace(/{{ agentName }}/g, "golden-thistle")
    .replace(/{{ (light|dark|auto)Pressed }}/g, (_, key) => String(key === scheme))
    .replace(/{{[^}]*}}/g, "");
}

async function compare(page, ref, width) {
  await ref.setViewportSize({width, height: 940});
  // The new palette, flat controls and mobile menu intentionally differ
  // from the recovered reference. Compare the shared typography and text.
  for (const selector of ["h1", ".repo-title", ".right-badge", ".button.primary", ".button.decline"]) {
    const actual = page.locator(selector).first();
    const expected = ref.locator(selector).first();
    assert.equal(await actual.innerText(), await expected.innerText(), selector);
    const font = el => getComputedStyle(el).fontFamily.split(",")[0];
    assert.equal(await actual.evaluate(font), await expected.evaluate(font), selector);
    if (selector !== ".right-badge") {
      const size = el => getComputedStyle(el).fontSize;
      assert.equal(await actual.evaluate(size), await expected.evaluate(size), selector);
    }
  }
}

async function run(browser, scheme, js) {
  const context = await browser.newContext({colorScheme: scheme, javaScriptEnabled: js, timezoneId: js ? "Europe/Copenhagen" : "UTC"});
  const errors = [];
  await context.route("**/*", route => {
    const url = new URL(route.request().url());
    if (url.origin !== "https://ui.example") {
      errors.push(url.origin);
      return route.abort();
    }
    if (url.pathname === "/reference") return route.fulfill({contentType: "text/html", body: reference(scheme)});
    return route.fulfill({path: "." + url.pathname});
  });
  const page = await context.newPage();
  page.on("pageerror", e => errors.push(e.message));
  let ref;
  if (!js && DESIGN_DIR && BASE_CSS) {
    ref = await context.newPage();
    await ref.goto("https://ui.example/reference");
    await ref.evaluate(() => document.fonts.ready);
  }
  await page.goto("https://ui.example/Log-long.html");
  assert.equal(await page.locator(".log li:visible").count(), 25);
  for (let batch = 1; batch <= 2; batch++) {
    const more = page.locator(".log-more:not([open]) > summary").first();
    if (js) await more.scrollIntoViewIfNeeded();
    else await more.click();
    await page.locator(".log-more[open]").nth(batch - 1).waitFor();
  }
  assert.equal(await page.locator(".log-more:not([open])").count(), 0);
  assert.ok(await page.locator(".log li:visible").count() > 50);
  for (const name of pages) {
    await page.goto("https://ui.example/" + name + ".html");
    await page.evaluate(() => document.fonts.ready);
    assert.ok(await page.evaluate(() => [...document.fonts].some(f => f.status === "loaded")));
    assert.doesNotMatch(await page.locator("body").innerText(), /int_hidden|int_old/);
    if (name === "Log") {
      const time = page.locator("time[datetime]").first();
      assert.match(js ? await time.getAttribute("title") : await time.innerText(), / UTC$/);
      if (js) assert.doesNotMatch(await time.innerText(), / UTC$/);
    }
    for (const width of widths) {
      await page.setViewportSize({width, height: 940});
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), name + " " + width);
      const pending = ["Main", "Intent", "Intent-permissions", "Replace"].includes(name);
      assert.equal(await page.locator(".mobile-menu .request-question").isVisible(), pending && width <= 600);
      if (!js) await page.screenshot({path: ["actual", name, scheme, width].join("-") + ".png"});
      if (name === "Replace") {
        const old = page.locator(".current-intent");
        const toggle = old.locator("summary");
        const proposal = page.locator(".intent-panel > .intent-quote pre");
        assert.ok(await proposal.isVisible());
        assert.ok(await old.locator("pre").isHidden());
        const box = await proposal.boundingBox();
        assert.ok((await toggle.boundingBox()).y >= box.y + box.height);
        await toggle.click();
        assert.ok(await old.locator("pre").isVisible());
        await toggle.click();
      }
      if (name === "Approved" || name === "Declined") {
        const mark = page.locator(width <= 600 ? ".mobile-menu summary img" : ".decision-mark img");
        const file = name.toLowerCase() + (scheme === "dark" ? "-dark.svg" : ".svg");
        assert.ok(await mark.isVisible());
        assert.ok(await mark.evaluate((img, file) =>
          img.naturalWidth > 0 && new URL(img.currentSrc).pathname === "/static/" + file, file));
        assert.equal(await page.locator(".decision-mark:visible").count(), width <= 600 ? 0 : 1);
      }
      if (name === "Main") {
        const actions = page.locator(".decision-actions .button");
        const sizes = await actions.evaluateAll(nodes => nodes.map(n => n.getBoundingClientRect().width));
        assert.ok(sizes.length === 2 && Math.abs(sizes[0] - sizes[1]) <= 1);
        assert.ok(await page.locator("main").evaluate(main =>
          [...main.querySelectorAll("code, .intent-text")].every(e => getComputedStyle(e).textOverflow !== "ellipsis")));
        const toggle = page.locator(".mobile-menu summary");
        assert.equal(await toggle.isVisible(), width <= 600);
        if (width <= 600) {
          assert.equal(await page.locator("nav:visible").count(), 0);
          await toggle.click();
          const links = await page.locator("nav:visible a").evaluateAll(nodes =>
            nodes.map(node => node.getBoundingClientRect().toJSON()));
          assert.equal(links.length, 3);
          for (const [i, link] of links.entries()) {
            assert.ok(link.height >= 44 && link.width >= width - 48);
            if (i) assert.ok(link.top >= links[i - 1].bottom);
          }
          assert.equal(await page.locator(".theme-switch:visible button").count(), 3);
          assert.equal(await page.locator('form[action="/logout"]:visible').count(), 1);
          if (!js) await page.screenshot({path: ["actual-menu", scheme, width].join("-") + ".png"});
          await toggle.press("Enter");
          assert.equal(await page.locator("nav:visible").count(), 0);
          await toggle.blur();
        }
      }
      if (name === "agents-collapsed") {
        const root = page.locator(".client-head .tree-fold summary").first();
        const child = page.locator('[aria-label="Toggle children of boat"]');
        const descendant = page.locator('.agent-name bdi[title="triage-helper"]');
        assert.ok(await child.isVisible());
        assert.ok(await descendant.isHidden());
        await child.click();
        assert.ok(await descendant.isVisible());
        const grants = page.locator(".tree-node:has(> .tree-fold) > .agent-wrap .agent-summary-line").first();
        await grants.click();
        assert.ok(await descendant.isVisible());
        assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
        await root.click();
        assert.ok(await child.isHidden());
        await root.click();
        assert.ok(await descendant.isVisible());
        await grants.click();
        await child.click();
      }
      if (ref && name === "Main") await compare(page, ref, width);
    }
    if (await page.locator(".rename").count()) {
      await page.locator(".rename summary").first().click();
      await page.locator("input[name=name]").first().fill("Test <name>");
      const input = page.locator(".rename-input").first();
      assert.ok(await input.isVisible());
      if (name.startsWith("agents-")) {
        assert.ok(await page.locator(".agent-summary-line").first().isHidden());
      }
      if (js) {
        await input.press("Escape");
        await input.waitFor({state: "hidden"});
        await page.locator(".rename summary").first().click();
        assert.notEqual(await input.inputValue(), "Test <name>");
        if (name === "Main") {
          const endpoint = "https://ui.example/agents/name";
          await page.route(endpoint, route => route.fulfill({status: 204}));
          await input.fill("Build worker");
          const sent = page.waitForRequest(endpoint);
          await input.blur();
          const fields = new URLSearchParams((await sent).postData());
          assert.equal(fields.get("name"), "Build worker");
          assert.equal(fields.get("inline"), "1");
          await input.waitFor({state: "hidden"});
          assert.equal(await page.locator(".rename summary bdi").first().innerText(), "Build worker");
          await page.unroute(endpoint);
        }
      }
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    }
  }
  assert.deepEqual(errors, []);
  await context.close();
}

(async () => {
  const browser = await chromium.launch({executablePath: CHROMIUM});
  try {
    for (const scheme of ["light", "dark"]) for (const js of [false, true]) await run(browser, scheme, js);
  } finally {
    await browser.close();
  }
})().catch(err => { console.error(err); process.exitCode = 1; });
