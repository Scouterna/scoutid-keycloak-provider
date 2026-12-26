// Clicks through the Phase 1 flows (F1-F5, F8, F9, reconnect, logout) in Chromium against the running
// prototype environment and saves a screenshot per step.
//
//   npm i --prefix /tmp/pw playwright && npx --prefix /tmp/pw playwright install chromium
//   NODE_PATH=/tmp/pw/node_modules node proto/browser-test.cjs [screenshot dir, default proto/shots]
//
// Needs the compose environment up (README). KEYCLOAK_PORT selects Keycloak (default 8180).
const { chromium } = require("playwright");
const fs = require("node:fs");
const path = require("node:path");

const KC = `http://localhost:${process.env.KEYCLOAK_PORT || 8180}`;
const FAM = "http://localhost:8081/";
const LED = "http://localhost:8082/";
const OUT = process.argv[2] || path.join(__dirname, "shots");
fs.mkdirSync(OUT, { recursive: true });

let n = 0;
let failures = 0;
const shot = (page, name) => page.screenshot({ path: path.join(OUT, `${String(++n).padStart(2, "0")}-${name}.png`), fullPage: true });
const expect = (ok, what) => { console.log(`${ok ? "PASS" : "FAIL"} ${what}`); if (!ok) failures++; };
const text = (page) => page.locator("body").innerText();

async function admin(pathAndQuery, method = "GET") {
  const t = await (await fetch(`${KC}/realms/master/protocol/openid-connect/token`, {
    method: "POST", body: new URLSearchParams({ grant_type: "password", client_id: "admin-cli", username: "admin", password: "admin" }),
  })).json();
  const r = await fetch(`${KC}/admin/realms/master${pathAndQuery}`, { method, headers: { Authorization: `Bearer ${t.access_token}` } });
  return r.status === 204 ? null : r.json();
}
const mock = (p) => fetch(`http://localhost:8091${p}`, { method: "POST", body: "{}" });

async function reset() {
  await admin("/logout-all", "POST");
  await mock("/admin/reset");
}

async function fillLogin(page, member, password) {
  await page.fill("#username input", member);
  await page.fill("#password input", password);
  await page.getByText("Kom ihåg mig").click();
  await page.locator('#kc-form-login [type="submit"]').click();
}

// Waits until a demo site shows its result message.
const siteDone = (page) => page.waitForSelector(".msg, pre", { timeout: 20000 });
const siteUser = async (page) => (await text(page)).match(/"preferred_username": "([^"]+)"/)?.[1];
const click = (page, label) => page.getByRole("button", { name: label }).first().click();

(async () => {
  const browser = await chromium.launch();
  const newPage = async () => (await browser.newContext({ viewport: { width: 1000, height: 900 }, locale: "sv-SE" })).newPage();

  // ---- Scenario 1: F1, F2, F5, F9, F8, reconnect, logout (Familjeportalen + Ledarportalen) ----
  await reset();
  let page = await newPage();
  await page.goto(FAM);
  await shot(page, "fam-start");
  await click(page, "Logga in");
  await page.waitForSelector("#username");
  await shot(page, "F1-no-accounts-password-form");
  expect(!(await text(page)).includes("Välj konto"), "F1: no accounts => password form, never an empty chooser");
  await fillLogin(page, "9100001", "losenA");
  await siteDone(page);
  await shot(page, "F1-fam-logged-in-as-A");
  expect((await siteUser(page))?.startsWith("9100001"), "F1: logged in as Förälder A (9100001)");

  await click(page, "Logga in");
  await siteDone(page);
  await shot(page, "F2-fam-silent-login");
  expect((await siteUser(page))?.startsWith("9100001"), "F2: bound account, silent login without any page");

  await click(page, "Byt konto");
  await page.getByText("Välj konto för").waitFor();
  await shot(page, "F5-fam-switch-account-chooser-with-A");
  expect(!(await text(page)).includes("Lägg till barn"), "'Lägg till barn' is hidden in Phase 1");
  await click(page, "Lägg till konto");
  await page.waitForSelector("#username");
  await shot(page, "F9-add-account-password-form-with-back-link");
  expect(await page.getByText("Tillbaka").first().isVisible(), "F9: password form has a back link");
  await page.getByText("Tillbaka").first().click();
  await page.getByText("Välj konto för").waitFor();
  await shot(page, "F9-back-link-returns-to-chooser");
  await click(page, "Lägg till konto");
  await page.waitForSelector("#username");
  await fillLogin(page, "9100002", "losenB");
  await siteDone(page);
  await shot(page, "F9-fam-logged-in-as-B");
  expect((await siteUser(page))?.startsWith("9100002"), "F9: new account B joined and the site continues as B");

  // F4: Ledarportalen has no binding yet and the browser now holds two accounts.
  await page.goto(LED);
  await click(page, "Kolla tyst");
  await page.waitForSelector(".msg");
  await shot(page, "F4-led-silent-check-account-selection-required");
  expect((await text(page)).includes("account_selection_required"), "prompt=none with two accounts and no binding => account_selection_required");
  await click(page, "Logga in");
  await page.getByText("Välj konto för").waitFor();
  await shot(page, "F4-led-chooser-two-accounts-self-only");
  expect((await text(page)).includes("Förälder A") && (await text(page)).includes("Förälder B"), "F4: chooser lists both accounts");
  await page.getByRole("button", { name: /Förälder A/ }).click();
  await siteDone(page);
  await shot(page, "F4-led-logged-in-as-A");
  expect((await siteUser(page))?.startsWith("9100001"), "F4: choosing A gives Ledarportalen A while Familjeportalen keeps B");
  await page.goto(FAM);
  await click(page, "Logga in");
  await siteDone(page);
  expect((await siteUser(page))?.startsWith("9100002"), "two websites, two different accounts in one browser");

  // Logout of one account (B). Keycloak asks first when it is not the last used account.
  await click(page, "Logga ut");
  await page.waitForSelector(".msg, input[name=confirmLogout]", { state: "attached" });
  await shot(page, "logout-one-account-confirm-or-done");
  if (await page.locator("input[name=confirmLogout]").count()) await page.getByRole("button", { name: "Logga ut" }).click();
  await page.waitForSelector(".msg");
  await shot(page, "logout-one-account-fam-logged-out");
  expect(!(await admin("/users?username=9100002@scoutnet&exact=true").then((u) => admin(`/users/${u[0].id}/sessions`))).length, "logout: B's session ended");
  await page.goto(LED);
  await click(page, "Logga in");
  await siteDone(page);
  expect((await siteUser(page))?.startsWith("9100001"), "logout: A is untouched and still silently available on Ledarportalen");
  await page.goto(FAM);

  // F8: Familjeportalen was bound to B, whose session is gone => chooser (D7) with only A left.
  await click(page, "Logga in");
  await page.getByText("Välj konto för").waitFor();
  await shot(page, "F8-fam-bound-account-expired-chooser-lists-A-only");
  const t8 = await text(page);
  expect(t8.includes("Förälder A") && !t8.includes("Förälder B"), "F8: bound account ended => chooser with the remaining account only");

  // Reconnect: A's Scoutnet token dies.
  await mock("/admin/revoke-tokens/forelder-a");
  await page.goto(FAM);
  await click(page, "Logga in");
  await page.getByText("Välj konto för").waitFor();
  await shot(page, "reconnect-card-for-A");
  expect((await text(page)).includes("Kopplingen behöver förnyas"), "dead Scoutnet token => 'reconnect needed' card");
  await page.getByRole("button", { name: /Förälder A/ }).click();
  await page.waitForSelector("#username");
  await shot(page, "reconnect-password-form-prefilled");
  expect((await page.inputValue("#username input")) === "9100001", "reconnect: A's password form with the member number prefilled");
  await fillLogin(page, "9100001", "losenA");
  await siteDone(page);
  await shot(page, "reconnect-fam-logged-in-as-A-again");
  expect((await siteUser(page))?.startsWith("9100001"), "reconnect: password login renews the account");

  // Logga ut från alla konton.
  await click(page, "Byt konto");
  await page.getByText("Välj konto för").waitFor();
  await click(page, "Logga ut från alla konton");
  await page.waitForSelector("#username");
  await shot(page, "logout-all-password-form");
  expect(await page.locator("#username").isVisible(), "logout all: back at the password form");
  await page.goto(LED);
  await click(page, "Kolla tyst");
  await page.waitForSelector(".msg");
  await shot(page, "logout-all-led-silent-check-login-required");
  expect((await text(page)).includes("login_required"), "after logout from all accounts nothing is silently available");

  // ---- Scenario 2: F3 "Fortsätt som" (exactly one account, no binding) ----
  await reset();
  page = await newPage();
  await page.goto(FAM);
  await click(page, "Logga in");
  await page.waitForSelector("#username");
  await fillLogin(page, "9100001", "losenA");
  await siteDone(page);
  await page.goto(LED);
  await click(page, "Logga in");
  await page.getByText("Fortsätt som Förälder A").waitFor();
  await shot(page, "F3-led-continue-as-single-account");
  await click(page, "Fortsätt som Förälder A");
  await siteDone(page);
  await shot(page, "F3-led-logged-in-as-A");
  expect((await siteUser(page))?.startsWith("9100001"), "F3: continuing gives A");

  await browser.close();
  console.log(failures ? `${failures} check(s) FAILED` : "all checks passed");
  process.exit(failures ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(2); });
