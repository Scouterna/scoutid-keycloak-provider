// Rendering test: what the HTTP end-to-end test (e2e_test.py) cannot see. Opens the themed pages in Chromium, checks
// what the user reads (Swedish texts, badges, buttons, names shown as plain text) and saves a screenshot per page.
// The flows themselves (sessions, tokens, cookies, links) are covered by e2e_test.py.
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
const OUT = process.argv[2] || path.join(__dirname, "shots");
fs.mkdirSync(OUT, { recursive: true });

let n = 0;
let failures = 0;
const shot = (page, name) => page.screenshot({ path: path.join(OUT, `${String(++n).padStart(2, "0")}-${name}.png`), fullPage: true });
const expect = (ok, what) => { console.log(`${ok ? "PASS" : "FAIL"} ${what}`); if (!ok) failures++; };
const text = (page) => page.locator("body").innerText();
const click = (page, label) => page.getByRole("button", { name: label }).first().click();

async function admin(pathAndQuery, method = "GET", body) {
  const t = await (await fetch(`${KC}/realms/master/protocol/openid-connect/token`, {
    method: "POST", body: new URLSearchParams({ grant_type: "password", client_id: "admin-cli", username: "admin", password: "admin" }),
  })).json();
  const r = await fetch(`${KC}/admin/realms/master${pathAndQuery}`, {
    method, headers: { Authorization: `Bearer ${t.access_token}`, ...(body ? { "Content-Type": "application/json" } : {}) }, body: body && JSON.stringify(body),
  });
  return r.status === 204 || r.status === 201 ? null : r.json();
}
const mock = (p, body = {}) => fetch(`http://localhost:8091${p}`, { method: "POST", body: JSON.stringify(body) });

async function reset() {
  await admin("/logout-all", "POST");
  for (const suffix of ["@eid", "@scoutnet"]) {
    for (const u of await admin(`/users?search=*${suffix}&max=200`)) if (u.username.endsWith(suffix)) await admin(`/users/${u.id}`, "DELETE");
  }
  await mock("/admin/reset");
  await mock("/admin/link-endpoint", { enabled: false });
}

async function eidLogin(page, username) {
  await page.getByText("Logga in med BankID").click();
  await page.fill("#username", username);
  await page.fill("#password", username);
  await page.click("#kc-login");
}

async function passwordLogin(page, member, password) {
  await page.fill("#username input", member);
  await page.fill("#password input", password);
  await page.getByText("Kom ihåg mig").click();
  await page.locator('#kc-form-login [type="submit"]').click();
}

(async () => {
  const browser = await chromium.launch();
  const newPage = async () => (await browser.newContext({ viewport: { width: 1000, height: 900 }, locale: "sv-SE" })).newPage();
  let page, t;

  // Found page, chooser with badges, linked accounts: e-ID login with the Scoutnet link endpoint on.
  await reset();
  await mock("/admin/link-endpoint", { enabled: true });
  page = await newPage();
  await page.goto(FAM);
  await click(page, "Logga in");
  await page.waitForSelector("#username");
  await shot(page, "login-page-with-eid-buttons");
  await eidLogin(page, "forelder-a");
  await page.getByText("Vi hittade de här kontona kopplade till dig").waitFor();
  await shot(page, "found-page");
  t = await text(page);
  expect(t.includes("Förälder A") && t.includes("Barn 1") && t.includes("Barn 2"), "found page lists the self link and both children");
  await click(page, "Fortsätt");
  await page.getByText("Välj konto för").waitFor();
  await shot(page, "chooser-eid-and-guardian-badges");
  t = await text(page);
  expect(t.includes("Via e-legitimation") && t.includes("Ditt barn"), "chooser: e-ID badge on the person's own account, guardian badge on the children");
  expect((await page.getByRole("button", { name: /Barn/ }).count()) === 2, "chooser: both children offered as buttons");
  await click(page, "Lägg till barn");
  await page.getByText("Mina kopplade konton").waitFor();
  await shot(page, "linked-accounts");
  t = await text(page);
  expect(t.includes("Barn 1") && t.includes("Barn 2") && t.includes("Scoutnet"), "linked accounts: both children with their source");

  // A name is text, never markup (the theme shows Scoutnet names with msgStr).
  await reset();
  await mock("/admin/rename/forelder-a", { first: "<i>Kursiv</i>", last: "<b>x</b>" });
  page = await newPage();
  await page.goto(FAM);
  await click(page, "Logga in");
  await page.waitForSelector("#username");
  await passwordLogin(page, "9100001", "losenA");
  await page.waitForURL(`${FAM}**`);
  await page.goto(FAM);
  await click(page, "Byt konto");
  await page.getByText("Välj konto för").waitFor();
  await shot(page, "chooser-name-with-markup");
  t = await text(page);
  expect(t.includes("<i>Kursiv</i>") && (await page.locator("main i, main b").count()) === 0, "a name containing HTML is shown literally, not interpreted");
  expect(!t.includes("Via e-legitimation") && t.includes("Inloggad"), "a session that a password opened is badged 'Inloggad', not as e-ID");

  await browser.close();
  console.log(failures ? `${failures} check(s) FAILED` : "all checks passed");
  process.exit(failures ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
