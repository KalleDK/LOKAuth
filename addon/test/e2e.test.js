// Simulates the app against a real server process: pairing, request, approval, revocation.
import test from "node:test";
import assert from "node:assert/strict";
import { spawn, execFileSync } from "node:child_process";
import { generateKeyPair, randomB64u, seal, open } from "../src/crypto.js";

const dir = new URL("../../server/", import.meta.url).pathname;
const port = 18080;
const base = `http://127.0.0.1:${port}`;

test("end to end through the relay", async (t) => {
  execFileSync("go", ["build", "-o", "/tmp/totp-server-e2e", "."], { cwd: dir });
  const proc = spawn("/tmp/totp-server-e2e", ["-addr", `127.0.0.1:${port}`], { stdio: "ignore" });
  t.after(() => proc.kill());
  for (let i = 0; i < 50; i++) {
    try { await fetch(base + "/v1/pairings/AAAAAAAAAAAAAAAAAAAAAA"); break; } catch { await new Promise((r) => setTimeout(r, 100)); }
  }
  const call = (method, path, token, body) =>
    fetch(base + path, { method, headers: { Authorization: "Bearer " + token }, body: body && JSON.stringify(body) });

  const addon = await generateKeyPair();
  const app = await generateKeyPair();
  const id = randomB64u(16), addonToken = randomB64u(32);
  const created = await fetch(base + "/v1/pairings", { method: "POST", body: JSON.stringify({ id, addon_pub: addon.pub, addon_token: addonToken, app_pub: app.pub, fcm_token: "t" }) });
  assert.equal(created.status, 201);
  const { app_token } = await created.json();
  const got = await (await call("GET", `/v1/pairings/${id}`, addonToken)).json();
  assert.equal(got.app_pub, app.pub);

  const rid = randomB64u(16);
  const req = await seal({ myPriv: addon.priv, theirPub: app.pub, t: "req", id: rid, plaintext: { domain: "example.com", emoji: 5 } });
  assert.equal((await call("POST", `/v1/pairings/${id}/requests`, addonToken, req)).status, 202);

  const poll = call("GET", `/v1/pairings/${id}/requests/${rid}/response?wait=10`, addonToken);
  const fetched = await (await call("GET", `/v1/pairings/${id}/requests/${rid}`, app_token)).json();
  const pt = await open({ myPriv: app.priv, theirPub: addon.pub, envelope: fetched, expectT: "req", expectId: rid });
  assert.deepEqual(pt, { domain: "example.com", emoji: 5 });
  const res = await seal({ myPriv: app.priv, theirPub: addon.pub, t: "res", id: rid, plaintext: { status: "approved", code: "123456", account: "a@b" } });
  assert.equal((await call("PUT", `/v1/pairings/${id}/requests/${rid}/response`, app_token, res)).status, 204);
  const back = await open({ myPriv: addon.priv, theirPub: app.pub, envelope: await (await poll).json(), expectT: "res", expectId: rid });
  assert.equal(back.code, "123456");

  assert.equal((await call("DELETE", `/v1/pairings/${id}`, app_token)).status, 204);
  assert.equal((await call("GET", `/v1/pairings/${id}`, addonToken)).status, 410);
});
