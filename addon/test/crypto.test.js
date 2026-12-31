import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { generateKeyPair, seal, open, fingerprint } from "../src/crypto.js";

const VECTOR = new URL("../../docs/test-vector.json", import.meta.url);

test("round trip, authentication and tamper detection", async () => {
  const addon = await generateKeyPair();
  const app = await generateKeyPair();
  const env = await seal({ myPriv: addon.priv, theirPub: app.pub, t: "req", id: "abc", plaintext: { domain: "example.com", emoji: 3 } });
  const pt = await open({ myPriv: app.priv, theirPub: addon.pub, envelope: env, expectT: "req", expectId: "abc" });
  assert.deepEqual(pt, { domain: "example.com", emoji: 3 });

  const server = await generateKeyPair(); // server knows only public keys; forging as the addon must fail
  const forged = await seal({ myPriv: server.priv, theirPub: app.pub, t: "req", id: "abc", plaintext: { domain: "evil.com", emoji: 1 } });
  await assert.rejects(open({ myPriv: app.priv, theirPub: addon.pub, envelope: forged, expectT: "req" }));
  await assert.rejects(open({ myPriv: app.priv, theirPub: addon.pub, envelope: { ...env, id: "abd" }, expectT: "req" }));
  await assert.rejects(open({ myPriv: app.priv, theirPub: addon.pub, envelope: env, expectT: "res" }));
  await assert.rejects(open({ myPriv: app.priv, theirPub: addon.pub, envelope: env, expectT: "req", now: env.ts + 500 }));
  assert.equal(await fingerprint(addon.pub, app.pub), await fingerprint(addon.pub, app.pub));
});

test("cross-platform vector (shared with the Android app tests)", async () => {
  if (!existsSync(VECTOR)) {
    const addon = await generateKeyPair();
    const app = await generateKeyPair();
    const plaintext = { domain: "example.com", emoji: 7 };
    const envelope = await seal({ myPriv: addon.priv, theirPub: app.pub, t: "req", id: "vector-id-0000000", plaintext });
    writeFileSync(VECTOR, JSON.stringify({ addon, app, plaintext, envelope, fingerprint: await fingerprint(addon.pub, app.pub) }, null, 2));
  }
  const v = JSON.parse(readFileSync(VECTOR, "utf8"));
  const pt = await open({ myPriv: v.app.priv, theirPub: v.addon.pub, envelope: v.envelope, expectT: "req", now: v.envelope.ts });
  assert.deepEqual(pt, v.plaintext);
  assert.equal(await fingerprint(v.addon.pub, v.app.pub), v.fingerprint);
});
