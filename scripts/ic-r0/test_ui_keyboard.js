// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later
"use strict";
// Keyboard-only E2E check for the local visual prototype.
// Uses Chrome DevTools Protocol; it does not call DOM click() to activate actions.
const { spawn } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const ROOT = path.resolve(__dirname, "../..");
const PAGE = path.join(ROOT, "docs/research/ic-r0/prototype/index.html");
const CHROME_CANDIDATES = [
  process.env.REA_CHROME,
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  "/usr/bin/google-chrome",
  "/usr/bin/chromium",
  "/usr/bin/chromium-browser",
].filter(Boolean);
const chrome = CHROME_CANDIDATES.find((candidate) => fs.existsSync(candidate));
if (!chrome) {
  console.error("No Chrome/Chromium executable found; set REA_CHROME");
  process.exit(2);
}
const port = 9300 + Math.floor(Math.random() * 500);
const profile = fs.mkdtempSync(path.join(os.tmpdir(), "icr0-keyboard-"));
const child = spawn(
  chrome,
  [
    "--headless=new",
    "--disable-gpu",
    "--no-sandbox",
    "--disable-background-networking",
    "--disable-component-update",
    "--no-first-run",
    "--no-default-browser-check",
    `--remote-debugging-port=${port}`,
    `--user-data-dir=${profile}`,
    `file://${PAGE}`,
  ],
  { stdio: ["ignore", "pipe", "pipe"] },
);
let stderr = "";
child.stderr.on("data", (chunk) => { stderr += chunk.toString(); });

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function target() {
  for (let attempt = 0; attempt < 100; attempt += 1) {
    try {
      const response = await fetch(`http://127.0.0.1:${port}/json/list`);
      const pages = await response.json();
      const page = pages.find((item) => item.type === "page" && item.url.includes("prototype/index.html"));
      if (page) return page;
    } catch (_) {
      // Chrome has not opened the debugging port yet.
    }
    await sleep(100);
  }
  throw new Error("Chrome debugging target did not appear: " + stderr.slice(-500));
}

async function main() {
  const page = await target();
  const ws = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => {
    ws.addEventListener("open", resolve, { once: true });
    ws.addEventListener("error", reject, { once: true });
  });
  let nextId = 0;
  const pending = new Map();
  ws.addEventListener("message", (event) => {
    const message = JSON.parse(event.data);
    if (message.id && pending.has(message.id)) {
      const { resolve, reject } = pending.get(message.id);
      pending.delete(message.id);
      if (message.error) reject(new Error(JSON.stringify(message.error)));
      else resolve(message.result);
    }
  });
  function send(method, params = {}) {
    return new Promise((resolve, reject) => {
      const id = ++nextId;
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new Error(`CDP timeout: ${method}`));
      }, 5000);
      pending.set(id, {
        resolve: (value) => { clearTimeout(timer); resolve(value); },
        reject: (error) => { clearTimeout(timer); reject(error); },
      });
      ws.send(JSON.stringify({ id, method, params }));
    });
  }
  async function evaluate(expression) {
    const result = await send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true });
    if (result.exceptionDetails) throw new Error(JSON.stringify(result.exceptionDetails));
    return result.result.value;
  }
  async function key(key, code, keyCode) {
    const down = {
      type: ["ArrowDown", "ArrowUp"].includes(key) ? "rawKeyDown" : "keyDown",
      key,
      code,
      windowsVirtualKeyCode: keyCode,
      nativeVirtualKeyCode: keyCode,
    };
    if (key === "Enter") {
      down.text = "\r";
      down.unmodifiedText = "\r";
    }
    await send("Input.dispatchKeyEvent", down);
    await send("Input.dispatchKeyEvent", {
      type: "keyUp",
      key,
      code,
      windowsVirtualKeyCode: keyCode,
      nativeVirtualKeyCode: keyCode,
    });
  }

  await send("Runtime.enable");
  for (let attempt = 0; attempt < 50; attempt += 1) {
    if ((await evaluate("document.readyState")) === "complete") break;
    await sleep(100);
  }
  await evaluate("document.getElementById('borrow').focus()");
  const focused = await evaluate("document.activeElement && document.activeElement.id");
  if (focused !== "borrow") throw new Error("keyboard focus did not land on borrow: " + focused);

  await key("Enter", "Enter", 13);
  await sleep(150);
  const borrowState = JSON.parse(await evaluate(`JSON.stringify({
    result: document.getElementById("result").textContent,
    borrowText: document.querySelector('[data-resource="drill"]').textContent,
    focus: document.activeElement && document.activeElement.id
  })`));
  if (!borrowState.result.includes('"status": "SIMULATED"')) throw new Error("Enter did not activate borrow: " + borrowState.result);
  if (!borrowState.borrowText.includes("borrowed")) throw new Error("drill was not borrowed: " + borrowState.borrowText);

  await key("Tab", "Tab", 9);
  await sleep(60);
  const tabFocus = await evaluate("document.activeElement && document.activeElement.id");
  if (tabFocus !== "return") throw new Error("Tab from borrow did not focus return: " + tabFocus);
  await key("Enter", "Enter", 13);
  await sleep(150);
  const returnState = JSON.parse(await evaluate(`JSON.stringify({
    result: document.getElementById("result").textContent,
    drillText: document.querySelector('[data-resource="drill"]').textContent
  })`));
  if (!returnState.result.includes('"status": "SIMULATED"')) throw new Error("Enter did not activate return: " + returnState.result);
  if (!returnState.drillText.includes("available")) throw new Error("drill was not returned: " + returnState.drillText);

  const expectedTabOrder = [
    "dispute", "exit", "dissolve", "fission", "rewrite",
    "dispute-select", "resolve", "conflict-select", "conflict-left", "decide-conflict", "join-federation", "fail-federation", "reset",
  ];
  const observedTabOrder = [];
  for (let index = 0; index < expectedTabOrder.length; index += 1) {
    await key("Tab", "Tab", 9);
    await sleep(40);
    observedTabOrder.push(await evaluate("document.activeElement && document.activeElement.id"));
  }
  if (JSON.stringify(observedTabOrder) !== JSON.stringify(expectedTabOrder)) {
    throw new Error("unexpected tab order: " + JSON.stringify(observedTabOrder));
  }

  await evaluate("document.getElementById('conflict-left').focus()");
  await key("ArrowDown", "ArrowDown", 40);
  await sleep(80);
  const decision = await evaluate("document.querySelector('input[name=\"conflict-decision\"]:checked').value");
  if (decision !== "adopt_right") throw new Error("ArrowDown did not select adopt_right: " + decision);
  await key("Tab", "Tab", 9);
  await sleep(60);
  const decisionFocus = await evaluate("document.activeElement && document.activeElement.id");
  if (decisionFocus !== "decide-conflict") throw new Error("Tab did not reach decide-conflict: " + decisionFocus);
  await key("Enter", "Enter", 13);
  await sleep(150);
  const conflictState = JSON.parse(await evaluate(`JSON.stringify({
    result: document.getElementById("result").textContent,
    panel: document.querySelector('[data-conflict="drill"]').textContent
  })`));
  if (!conflictState.result.includes('"status": "SIMULATED"')) throw new Error("Enter did not record conflict decision: " + conflictState.result + " panel=" + conflictState.panel);
  if (!conflictState.panel.includes("RESOLVED_BY_DECISION")) throw new Error("conflict not resolved: " + JSON.stringify(conflictState));
  if (!conflictState.panel.includes("adopt_right")) throw new Error("decision not shown: " + conflictState.panel);
  await evaluate("document.getElementById('join-federation').focus()");
  await key("Enter", "Enter", 13);
  await sleep(150);
  const joined = JSON.parse(await evaluate(`JSON.stringify({
    result: document.getElementById("result").textContent,
    federation: document.getElementById("federation-status").textContent
  })`));
  if (!joined.result.includes('"status": "SIMULATED"')) throw new Error("join federation failed: " + joined.result);
  if (!joined.federation.includes("active")) throw new Error("federation not active: " + joined.federation);
  if (!joined.federation.includes("fed-borrow-bob")) throw new Error("delegated authority missing: " + joined.federation);

  await evaluate("document.getElementById('fail-federation').focus()");
  await key("Enter", "Enter", 13);
  await sleep(150);
  const failed = JSON.parse(await evaluate(`JSON.stringify({
    result: document.getElementById("result").textContent,
    federation: document.getElementById("federation-status").textContent
  })`));
  if (!failed.result.includes('"status": "SIMULATED"')) throw new Error("federation failure failed: " + failed.result);
  if (!failed.federation.includes("failed")) throw new Error("federation not failed: " + failed.federation);
  console.log("IC-R0 keyboard E2E OK: borrow -> return -> tab order -> conflict -> federation failure");
  ws.close();
}

main()
  .catch((error) => {
    console.error(error.stack || error.message);
    process.exitCode = 1;
  })
  .finally(async () => {
    child.kill("SIGTERM");
    await sleep(300);
    try { fs.rmSync(profile, { recursive: true, force: true }); } catch (_) {}
    process.exit(process.exitCode || 0);
  });
