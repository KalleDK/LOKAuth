import qrcode from "qrcode-generator";
import { EMOJIS, generateKeyPair, randomB64u, seal, open, fingerprint } from "./crypto.js";

const $ = (id) => document.getElementById(id);
const VIEWS = ["setup", "pairing", "confirm", "ready", "waiting", "result"];
const store = browser.storage.local;
let cancelled = false;

function show(view) {
  for (const v of VIEWS) $(v).hidden = v !== view;
}
const setError = (m) => ($("error").textContent = m || "");

class Revoked extends Error {}

async function api(st, method, path, body, signal) {
  const res = await fetch(st.server + path, {
    method,
    headers: { Authorization: "Bearer " + st.token, "Content-Type": "application/json" },
    body: body ? JSON.stringify(body) : undefined,
    signal,
  });
  if (res.status === 410) throw new Revoked();
  return res;
}

async function resetPairing(message) {
  const { server, name } = await store.get(["server", "name"]);
  await store.clear();
  await store.set({ server, name });
  setError(message);
  await init();
}

async function startPairing() {
  const server = $("server").value.trim().replace(/\/+$/, "");
  const name = $("name").value.trim() || "Firefox";
  if (!/^https?:\/\//.test(server)) return setError("Enter the server URL");
  const kp = await generateKeyPair();
  await store.set({ server, name, id: randomB64u(16), token: randomB64u(32), pub: kp.pub, priv: kp.priv, appPub: null, confirmed: false });
  setError("");
  await init();
}

function renderQr(st) {
  const qr = qrcode(0, "M");
  qr.addData(JSON.stringify({ v: 1, s: st.server, id: st.id, pub: st.pub, tok: st.token, name: st.name }));
  qr.make();
  const img = document.createElement("img");
  img.src = qr.createDataURL(4, 2);
  $("qr").replaceChildren(img);
}

async function waitForApp(st) {
  while (!cancelled) {
    try {
      const res = await api(st, "GET", "/v1/pairings/" + st.id);
      if (res.ok) {
        const { app_pub } = await res.json();
        await store.set({ appPub: app_pub });
        return init();
      }
    } catch (e) {
      if (e instanceof Revoked) return resetPairing("Pairing was revoked.");
    }
    await new Promise((r) => setTimeout(r, 2000));
  }
}

async function activeDomain() {
  const [tab] = await browser.tabs.query({ active: true, currentWindow: true });
  try {
    const u = new URL(tab.url);
    return /^https?:$/.test(u.protocol) ? u.hostname.replace(/^www\./, "") : "";
  } catch {
    return "";
  }
}

async function requestCode(st) {
  setError("");
  const domain = await activeDomain();
  if (!domain) return setError("Open a website tab first.");
  const emoji = crypto.getRandomValues(new Uint8Array(1))[0] % EMOJIS.length;
  const rid = randomB64u(16);
  const envelope = await seal({ myPriv: st.priv, theirPub: st.appPub, t: "req", id: rid, plaintext: { domain, emoji } });
  try {
    const res = await api(st, "POST", `/v1/pairings/${st.id}/requests`, envelope);
    if (!res.ok) return setError("Could not send the request (" + res.status + ").");
  } catch (e) {
    if (e instanceof Revoked) return resetPairing("Pairing was revoked in the app.");
    return setError("Server unreachable.");
  }
  $("emoji").textContent = EMOJIS[emoji];
  $("wait-status").textContent = "Waiting for approval…";
  show("waiting");

  const deadline = Date.now() + 115000;
  while (Date.now() < deadline && !cancelled) {
    try {
      const res = await api(st, "GET", `/v1/pairings/${st.id}/requests/${rid}/response?wait=25`);
      if (res.status === 200) {
        const pt = await open({ myPriv: st.priv, theirPub: st.appPub, envelope: await res.json(), expectT: "res", expectId: rid });
        if (pt.status !== "approved") {
          show("ready");
          return setError("Request denied.");
        }
        $("code").textContent = pt.code;
        $("account").textContent = pt.account || "";
        try {
          await navigator.clipboard.writeText(pt.code);
          $("copied").textContent = "Copied to clipboard.";
        } catch {
          $("copied").textContent = "";
        }
        return show("result");
      }
    } catch (e) {
      if (e instanceof Revoked) return resetPairing("Pairing was revoked in the app.");
      await new Promise((r) => setTimeout(r, 2000));
    }
  }
  show("ready");
  setError("Request timed out.");
}

async function init() {
  const st = await store.get();
  if (!st.id) {
    $("server").value = st.server || "";
    $("name").value = st.name || "";
    return show("setup");
  }
  if (!st.appPub) {
    renderQr(st);
    show("pairing");
    cancelled = false;
    return waitForApp(st);
  }
  if (!st.confirmed) {
    $("sas").textContent = await fingerprint(st.pub, st.appPub);
    return show("confirm");
  }
  $("domain").textContent = (await activeDomain()) || "(no website)";
  show("ready");
}

$("start").onclick = startPairing;
$("cancel-pairing").onclick = () => { cancelled = true; resetPairing(""); };
$("confirm-ok").onclick = async () => { await store.set({ confirmed: true }); init(); };
$("confirm-bad").onclick = () => {
  resetPairing("Pairing aborted. Revoke it in the app if it was created.");
};
$("request").onclick = async () => requestCode(await store.get());
$("unpair").onclick = () => resetPairing("");
$("done").onclick = () => window.close();
window.addEventListener("unload", () => { cancelled = true; });

init();
