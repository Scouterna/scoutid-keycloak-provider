// Clicks through the Phase 1 flows (F1-F5, F8, F9, reconnect, logout) and the Phase 2 flows (e-ID login, F6, F7, F10,
// F11, found page, D31, linked sessions ending with the person session) in Chromium against the running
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

async function deleteUsers(suffix) {
  for (const u of await admin(`/users?search=*${suffix}&max=200`)) if (u.username.endsWith(suffix)) await admin(`/users/${u.id}`, "DELETE");
}

// Every scenario starts without sessions, person and member users, audit events, with the link endpoint off.
async function reset() {
  await admin("/logout-all", "POST");
  await deleteUsers("@eid");
  await deleteUsers("@scoutnet");
  await admin("/events", "DELETE");
  await mock("/admin/reset");
  await linkEndpoint(false);
}
const linkEndpoint = (enabled) => fetch("http://localhost:8091/admin/link-endpoint", { method: "POST", body: JSON.stringify({ enabled }) });

// Logs in with a fake e-ID ("BankID" or "Freja eID") on the ScoutID login page the page is showing.
async function eidLogin(page, button, username) {
  await page.getByText(`Logga in med ${button}`).click();
  await page.fill("#username", username);
  await page.fill("#password", username);
  await page.click("#kc-login");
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
  await page.getByText("Du är utloggad", { exact: true }).waitFor();
  await shot(page, "logout-all-signed-out");
  expect(await page.getByText("Logga in igen").isVisible(), "logout all: the 'signed out' page");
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

  // ---- Scenario 3: e-ID login, F10 connect yourself, F11 connect a child, F6, F7 ----
  await reset();
  page = await newPage();
  await page.goto(FAM);
  await click(page, "Logga in");
  await page.waitForSelector("#username");
  await shot(page, "eid-login-page-with-bankid-and-freja-buttons");
  await eidLogin(page, "BankID", "forelder-a");
  await page.getByText("Är du själv medlem i Scouterna?").waitFor();
  await shot(page, "F10-connect-yourself");
  expect((await page.inputValue("#personnummer input")).startsWith("19000101-") && !(await page.content()).includes("190001010001"), "F10: masked personnummer shown, the full number never");
  await page.fill("#password input", "fel");
  await click(page, "Koppla mitt konto");
  await page.getByText("Lösenordet stämde inte").waitFor();
  await shot(page, "F10-connect-yourself-wrong-password");
  await click(page, "Inte nu");
  await page.getByText("Lägg till barn").waitFor();
  await shot(page, "chooser-person-without-accounts-add-child");
  expect(!(await text(page)).includes("Förälder A"), "'Inte nu': no member account yet, only 'Lägg till barn'");
  await click(page, "Lägg till barn");
  await page.getByText("Mina kopplade konton").waitFor();
  await shot(page, "F11-linked-accounts-empty");
  await page.fill("#childUsername input", "190001010001");
  await page.fill("#childPassword input", "losenA");
  await click(page, "Koppla barnets konto");
  await page.getByText("Det här är ditt eget personnummer").waitFor();
  await shot(page, "F11-own-personnummer-offers-self-link");
  await click(page, "Koppla mitt konto");
  await page.getByText("Är du själv medlem i Scouterna?").waitFor();
  await page.fill("#password input", "losenA");
  await click(page, "Koppla mitt konto");
  await page.getByText("är nu kopplat").waitFor();
  await shot(page, "F10-self-linked-from-linked-accounts");
  await page.fill("#childUsername input", "9100005");
  await page.fill("#childPassword input", "losenBarn1");
  await click(page, "Koppla barnets konto");
  await page.getByText("Barn 1 är nu kopplat").waitFor();
  await shot(page, "F11-child-linked");
  await page.fill("#childUsername input", "9100005");
  await page.fill("#childPassword input", "losenBarn1");
  await click(page, "Koppla barnets konto");
  await page.getByText("redan kopplat").waitFor();
  await shot(page, "F11-already-linked");
  await page.getByText("Tillbaka").first().click();
  await page.getByText("Välj konto för").waitFor();
  await shot(page, "F6-chooser-with-own-account-and-child");
  expect((await text(page)).includes("Ditt barn") && (await text(page)).includes("Via e-legitimation"), "F6: A via e-ID and Barn 1 with the guardian badge");
  await page.getByRole("button", { name: /Barn 1/ }).click();
  await siteDone(page);
  await shot(page, "F6-fam-logged-in-as-child-with-act");
  let t = await text(page);
  expect((await siteUser(page))?.startsWith("9100005") && /"scoutid_relation": "guardian"/.test(t) && /"act":/.test(t), "F6: guardian session without a password: sub is the child, scoutid_relation=guardian, act present");

  await page.goto(LED);
  await click(page, "Byt konto");
  await page.getByText("Välj konto för").waitFor();
  await shot(page, "F7-led-self-only-child-greyed-out");
  t = await text(page);
  expect(t.includes("Inte tillgängligt här") && !t.includes("Lägg till barn"), "F7: self-only service greys out the child");
  await page.getByRole("button", { name: /Förälder A/ }).click();
  await siteDone(page);
  await shot(page, "F7-led-logged-in-as-A-self");
  t = await text(page);
  expect((await siteUser(page))?.startsWith("9100001") && /"scoutid_relation": "self"/.test(t) && !/"act":/.test(t), "F7: Ledarportalen gets A with scoutid_relation=self and no act");

  // Linked sessions end with the person: remove a link, then log out of everything.
  await page.goto(FAM);
  await click(page, "Byt konto");
  await page.getByText("Välj konto för").waitFor();
  await click(page, "Lägg till barn");
  await page.getByText("Mina kopplade konton").waitFor();
  page.once("dialog", (d) => d.accept());
  await page.getByRole("button", { name: /Ta bort kopplingen till Barn 1/ }).click();
  await page.getByText("Kopplingen till Barn 1 är borttagen").waitFor();
  await shot(page, "F11-child-link-removed");
  await page.getByText("Tillbaka").first().click();
  await page.getByText("Välj konto för").waitFor();
  expect(!(await text(page)).includes("Barn 1"), "removed link: the child is no longer offered");
  expect(!(await admin("/users?username=9100005@scoutnet&exact=true").then((u) => admin(`/users/${u[0].id}/sessions`))).length, "removed link: the child's guardian session ended");
  await click(page, "Logga ut från alla konton");
  await page.getByText("Du är utloggad", { exact: true }).waitFor();
  await shot(page, "logout-all-after-eid");

  // ---- Scenario 4: Scoutnet link endpoint on => found page (F6), Förälder C "not a member", two e-IDs, person logout ----
  await reset();
  await linkEndpoint(true);
  page = await newPage();
  await page.goto(FAM);
  await click(page, "Logga in");
  await page.waitForSelector("#username");
  await eidLogin(page, "BankID", "forelder-a");
  await page.getByText("Vi hittade de här kontona kopplade till dig").waitFor();
  await shot(page, "found-page-links-from-scoutnet");
  t = await text(page);
  expect(t.includes("Barn 1") && t.includes("Barn 2") && t.includes("Förälder A"), "link endpoint on: found page lists the self link and both children");
  await click(page, "Fortsätt");
  await page.getByText("Välj konto för").waitFor();
  await shot(page, "F6-chooser-a-and-two-children");
  expect((await page.getByRole("button", { name: /Barn/ }).count()) === 2, "F6: two children offered next to A");
  await page.getByRole("button", { name: /Barn 2/ }).click();
  await siteDone(page);
  expect((await siteUser(page))?.startsWith("9100006"), "F6: Barn 2 chosen from the Scoutnet link");
  await page.goto(FAM);
  await click(page, "Byt konto");
  await page.getByText("Välj konto för").waitFor();
  await shot(page, "chooser-with-live-guardian-session");
  // The person session ends (admin logout): the child session does not survive it.
  const person = (await admin("/users?search=*%40eid&max=10")).find((u) => u.username.endsWith("@eid"));
  for (const sess of await admin(`/users/${person.id}/sessions`)) await admin(`/sessions/${sess.id}`, "DELETE");
  await page.reload();
  await page.waitForSelector("#username");
  await shot(page, "person-session-ended-children-gone");
  expect(!(await admin("/users?username=9100006@scoutnet&exact=true").then((u) => admin(`/users/${u[0].id}/sessions`))).length, "person session ended: the guardian session ended with it");

  await linkEndpoint(false);
  page = await newPage();
  await page.goto(FAM);
  await click(page, "Logga in");
  await page.waitForSelector("#username");
  await eidLogin(page, "Freja eID", "forelder-c");
  await page.getByText("Är du själv medlem i Scouterna?").waitFor();
  await page.getByText("Jag är inte medlem").click();
  await page.getByText("Lägg till barn").waitFor();
  await shot(page, "forelder-c-not-a-member");
  expect((await admin("/users?search=*%40eid&max=10")).filter((u) => u.username.endsWith("@eid")).length === 2, "Förälder C is a second, separate person");

  // ---- Scenario 5: D31 and two e-IDs for one person ----
  await reset();
  await linkEndpoint(true);
  page = await newPage();
  await page.goto(FAM);
  await click(page, "Logga in");
  await page.waitForSelector("#username");
  await eidLogin(page, "BankID", "forelder-a");
  await click(page, "Fortsätt");
  await page.getByText("Välj konto för").waitFor();
  await linkEndpoint(false);
  page = await newPage();
  await page.goto(FAM);
  await click(page, "Logga in");
  await page.waitForSelector("#username");
  await fillLogin(page, "9100001", "losenA");
  await siteDone(page);
  await click(page, "Byt konto");
  await page.getByText("Välj konto för").waitFor();
  await shot(page, "D31a-password-login-offers-the-persons-children");
  t = await text(page);
  expect(t.includes("Barn 1") && t.includes("Barn 2") && !t.includes("Lägg till barn"), "D31 (a): password login as a person's self link offers the guardian links, but no 'Lägg till barn'");
  await page.goto(FAM);
  await click(page, "Byt konto");
  await page.getByText("Välj konto för").waitFor();
  await click(page, "Lägg till konto");
  await page.waitForSelector("#username");
  await eidLogin(page, "Freja eID", "forelder-a");
  await page.getByText("Välj konto för").waitFor();
  await shot(page, "two-eids-same-person-freja-after-bankid");
  expect((await admin("/users?search=*%40eid&max=10")).filter((u) => u.username.endsWith("@eid")).length === 1, "A via BankID and Freja eID is one person");
  expect((await text(page)).includes("Lägg till barn"), "the e-ID login of the same person upgrades the assurance: 'Lägg till barn' is offered");

  await browser.close();
  console.log(failures ? `${failures} check(s) FAILED` : "all checks passed");
  process.exit(failures ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(2); });
