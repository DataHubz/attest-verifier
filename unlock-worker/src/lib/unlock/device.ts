import { DIRECTORY_CONTRACT, raiseUnlockAlarm, type DirectorySource, type ProofResponse } from "@/lib/key-directory-client";
import type { AgeSource, SlotAge } from "@/lib/key-age";
import { trustStore } from "@/lib/trust-store";
import { b64, sha256Hex } from "@/lib/unlock/codec";
import { openDeviceCopy } from "@/lib/unlock/device-copy";
import { DeviceListError, liveEntries, verifyDeviceList, type DeviceList, type SignedDeviceList } from "@/lib/unlock/device-list";
import { runUnlock, type Outcome, type PendingResponse, type RecentUnlock, type UnlockReport } from "@/lib/unlock/run";
import { signDeviceRequest } from "@/lib/unlock/signed-request";
import { signText } from "@/lib/signing-key";
import { nextKeyStatement } from "@/lib/unlock/device-list";
import { contextQueue } from "@/lib/unlock/browser-lock";

/**
 * This device as one that unlocks documents for its owner's new signers (design 3.2). DOM-free: the service worker and
 * the pages share it, through the trust store (src/lib/trust-store.ts).
 *
 * It holds only its own keys, made here and never exported: the device key(s) that device copies are wrapped to, and the
 * credential that signs its requests. It pins the account's signing public key and the newest device list version it
 * saw, so a list Attest made, or an older one bringing back a device that was turned off, is refused. No secret derived
 * from the account key is ever stored on the device.
 */

export interface DeviceState {
  id: string;
  /** The owner's address (lowercase), and the SHA-256 of the account key the device was turned on for. */
  email: string;
  account: string;
  /** The account's signing public key, pinned when the device was turned on. */
  signPublicKey: string;
  /** The newest signed device list version this device has seen. */
  listVersion: number;
  /** The device keys this device holds, by the SHA-256 of their public key; the current one is `keyFp`. */
  keys: Record<string, CryptoKey>;
  keyFp: string;
  deviceKeySpki: string;
  /** The next device key, registered with Attest and listed at a renewal, then switched to. */
  next: { key: CryptoKey; spki: string; fp: string; registered: boolean } | null;
  /** Keys replaced by a rotation, kept while a device copy may still be wrapped to them. */
  retired: Record<string, number>;
  credential: CryptoKey;
  credentialSpki: string;
  label: string;
  /** Lock-screen notifications leave the document's title out (D4). */
  hideTitles: boolean;
  /** The account's language ("en", "es", "pt-BR") as the app last stored it here: the worker's notices are in it. */
  locale?: string;
  enrolledAt: number;
  /** A key the device list named for this device that it doesn't hold, already reported and registered for again. */
  unheldKey?: string;
}

const STATE = "device:self";

export async function deviceState(): Promise<DeviceState | null> {
  return (await trustStore().get<DeviceState>(STATE)) ?? null;
}
export async function saveDeviceState(s: DeviceState) {
  await trustStore().set(STATE, s);
}
/** Change this device's state in one transaction of the trust store; the state as stored after it (none: no device). */
export async function updateDeviceState(fn: (s: DeviceState) => DeviceState | undefined): Promise<DeviceState | undefined> {
  return trustStore().update<DeviceState>(STATE, (cur) => (cur ? fn(cur) : cur));
}
/**
 * Forget this device: its keys are deleted, so nothing wrapped to them opens here again. `off`: Attest turned it off (from
 * another device, at sign-out, after 90 days, a key reset, or it left the device list), noted for its Security page.
 */
export async function forgetDevice(off?: { reason: string }) {
  await trustStore().del(STATE);
  if (off) await trustStore().set(OFF_NOTE, { at: Date.now(), reason: off.reason });
}
const OFF_NOTE = "device:off";
/** When and why Attest last turned this device off, until it's turned on again. */
export async function turnedOffNote(): Promise<{ at: number; reason: string } | null> {
  return (await trustStore().get<{ at: number; reason: string }>(OFF_NOTE)) ?? null;
}
export async function clearTurnedOffNote() {
  await trustStore().del(OFF_NOTE);
}

/** New device keys: RSA-OAEP 2048 (decrypt only, non-extractable) and its public key, SPKI base64. */
export async function newDeviceKey(): Promise<{ key: CryptoKey; spki: string; fp: string }> {
  const kp = (await globalThis.crypto.subtle.generateKey({ name: "RSA-OAEP", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, false, ["encrypt", "decrypt"])) as CryptoKeyPair;
  const spki = b64(await globalThis.crypto.subtle.exportKey("spki", kp.publicKey));
  return { key: kp.privateKey, spki, fp: await sha256Hex(spki) };
}
/** A new device credential: ECDSA P-256 (sign only, non-extractable) and its public key, SPKI base64. */
export async function newCredential(): Promise<{ key: CryptoKey; spki: string; fp: string }> {
  const kp = (await globalThis.crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"])) as CryptoKeyPair;
  const spki = b64(await globalThis.crypto.subtle.exportKey("spki", kp.publicKey));
  return { key: kp.privateKey, spki, fp: await sha256Hex(spki) };
}

// ---- Attest's API, signed by this device ------------------------------------------------------------------------------

export class DeviceOffError extends Error {
  constructor(
    code: string,
    readonly reason: string = "turned_off"
  ) {
    super(code);
  }
}

/** A request signed by this device's credential (no cookie needed). Throws DeviceOffError when Attest no longer serves it. */
export async function deviceFetch(s: DeviceState, method: string, path: string, body?: unknown): Promise<Response> {
  const text = body === undefined ? "" : JSON.stringify(body);
  const headers: Record<string, string> = await signDeviceRequest(s.credential, s.id, method, path, text);
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const res = await fetch(path, { method, headers, body: body === undefined ? undefined : text, credentials: "omit", cache: "no-store" });
  if (res.status === 403 || res.status === 401) {
    const err = ((await res.clone().json().catch(() => ({}))) as { error?: { code?: string; reason?: string } }).error;
    if (err?.code === "device_off" || err?.code === "unknown_device") throw new DeviceOffError(err.code, err.reason ?? "turned_off");
  }
  return res;
}

async function json<T>(res: Response): Promise<T> {
  const d = (await res.json().catch(() => ({}))) as T & { error?: { message?: string } };
  if (!res.ok) throw new Error(d.error?.message ?? `Attest answered ${res.status}`);
  return d;
}

/** The key directory, through this device's signed routes (the service worker may have no web session). */
export const deviceDirectory = (s: DeviceState): DirectorySource => ({
  proofs: async (emailHashes) => json<ProofResponse>(await deviceFetch(s, "POST", "/api/unlock/directory", { emailHashes, directory: DIRECTORY_CONTRACT })),
  refresh: async () => {
    await deviceFetch(s, "POST", "/api/unlock/directory", { refresh: true }).catch(() => null);
  },
});
export const deviceAges = (s: DeviceState): AgeSource => async (emailHashes) => (await json<{ ages: SlotAge[] }>(await deviceFetch(s, "POST", "/api/unlock/ages", { emailHashes, directory: DIRECTORY_CONTRACT }))).ages;

// ---- the device list, checked here ------------------------------------------------------------------------------------

/**
 * Check the account's newest signed list against the pinned signing key, the account key and the newest version seen
 * here, and remember its version. Throws DeviceListError (the alarm is raised for a list that doesn't verify or rolls
 * back), or DeviceOffError when the list no longer names this device with its keys.
 */
export async function checkOwnList(s: DeviceState, signed: SignedDeviceList | null): Promise<DeviceList> {
  if (!signed) throw new DeviceOffError("no list");
  let list: DeviceList;
  try {
    list = await verifyDeviceList(signed, s.signPublicKey, { account: s.account, minVersion: s.listVersion });
  } catch (e) {
    // The newest list is another key's: the account's key was reset, which turns every device of the old key off.
    if (e instanceof DeviceListError && e.problem === "account") throw new DeviceOffError("key reset");
    if (e instanceof DeviceListError && e.problem !== "malformed") await raiseUnlockAlarm(`device list: ${e.message}`).catch(() => {});
    throw e;
  }
  if (list.version > s.listVersion) await updateDeviceState((cur) => ({ ...cur, listVersion: Math.max(cur.listVersion, list.version) }));
  const credentialFp = await sha256Hex(s.credentialSpki);
  const mine = liveEntries(list).find((d) => d.id === s.id && d.credential === credentialFp);
  if (!mine) throw new DeviceOffError("not listed");
  // A renewal listed the next key: switch to it, and keep the old one while copies may still be wrapped to it. Decided
  // on the state as stored, so the switch happens once even when another run (without Web Locks) made it meanwhile.
  if (s.next && mine.key === s.next.fp && s.keyFp !== s.next.fp) {
    await updateDeviceState((cur) => {
      const next = cur.next;
      if (!next || next.fp !== mine.key || cur.keyFp === next.fp) return cur;
      return { ...cur, keys: { ...cur.keys, [next.fp]: next.key }, keyFp: next.fp, deviceKeySpki: next.spki, next: null, retired: { ...cur.retired, [cur.keyFp]: Date.now() } };
    });
  }
  // The key the list names for this device must be one it holds: copies are wrapped to it.
  const now = (await deviceState()) ?? s;
  if (!now.keys[mine.key]) await keyNotHeld(now, mine.key);
  else if (now.unheldKey) {
    await updateDeviceState((cur) => {
      const { unheldKey: _, ...rest } = cur;
      return rest;
    });
  }
  return list;
}

/**
 * The device list names a key for this device that it doesn't hold, so copies wrapped to it can't be opened here. Its
 * registration of a next key was lost (two runs side by side in an older worker), its state lost the key, or another
 * copy of this browser profile, holding the same credential, registered a key of its own: the device can't tell which.
 * So it does both safe things, once per listed key. It registers a key it holds again (its next key, or a new one),
 * which the next renewal at a passkey prompt lists, after which Attest serves it and the renewing browser wraps copies to
 * it: re-registering grants nothing, as only this device's credential signs a next key and only the account's signing
 * key lists it. And it raises its alarm and tells DataHubz, so a copied profile, or a fault, is seen rather than healed
 * in silence. Nothing is opened with a key it doesn't hold, so nothing is shared meanwhile.
 */
async function keyNotHeld(s: DeviceState, listed: string): Promise<void> {
  let first = false;
  const marked = await updateDeviceState((cur) => {
    if (cur.unheldKey === listed) return cur;
    first = true;
    return { ...cur, unheldKey: listed, next: cur.next ? { ...cur.next, registered: false } : null };
  });
  if (!first || !marked) return;
  const detail = `device key: this device doesn't hold the key the device list names for it (${listed.slice(0, 16)}), so documents wrapped to that key can't be unlocked here. It registered a key it holds again, which the next passkey prompt on any of your devices lists. If this browser's profile was copied to another computer, turn this device off on your Security page.`;
  await raiseUnlockAlarm(detail).catch(() => {});
  await deviceFetch(s, "POST", "/api/unlock/alarm", { reason: "unlock", detail }).catch(() => null);
  await prepareNextKey(marked).catch(() => {});
}

/**
 * Make and register the next device key (rotated in at the next renewal), when there is none registered yet. A key made
 * here is stored only if none is stored meanwhile, and the stored one is what's registered: two runs side by side (a tab's
 * and the worker's, in a browser without Web Locks) register the same key, the one this device holds, whatever order
 * Attest takes them in. It counts as registered only if it is still the stored next key once Attest took it.
 */
export async function prepareNextKey(s: DeviceState): Promise<void> {
  if (s.next?.registered) return;
  const made = s.next ? null : { ...(await newDeviceKey()), registered: false };
  const cur = made ? await updateDeviceState((c) => (c.next ? c : { ...c, next: made })) : await deviceState();
  const next = cur?.next;
  if (!cur || !next || next.registered) return;
  const res = await deviceFetch(cur, "PATCH", "/api/unlock/device", { nextKey: next.spki, nextKeySig: await signText(cur.credential, nextKeyStatement(cur.id, next.fp)) });
  if (res.ok) await updateDeviceState((c) => (c.next?.fp === next.fp ? { ...c, next: { ...c.next, registered: true } } : c));
}

/** Delete keys a rotation replaced once no device copy refers to them (or after 60 days). */
async function dropRetiredKeys(copyKeys: string[]) {
  const cutoff = Date.now() - 60 * 86_400_000;
  await updateDeviceState((cur) => {
    const retired = { ...cur.retired };
    const keys = { ...cur.keys };
    for (const [fp, since] of Object.entries(cur.retired)) {
      if (copyKeys.includes(fp) && since > cutoff) continue;
      delete retired[fp];
      delete keys[fp];
    }
    return { ...cur, keys, retired };
  });
}

// ---- the run ----------------------------------------------------------------------------------------------------------

export type DeviceRunResult =
  | { status: "done"; outcomes: Outcome[]; recent: RecentUnlock[]; label: string; hideTitles: boolean; locale?: string }
  | { status: "off"; reason: string }
  | { status: "none" }
  | { status: "error"; message: string };

/** Without Web Locks, or where this context can't take them: one run at a time in this tab or worker. */
const runsHere = contextQueue();

async function withLock<T>(fn: () => Promise<T>, wait: boolean): Promise<T | null> {
  // Two tabs and the service worker never run at once on one device. A page's periodic check skips while another run
  // holds it; a push waits for it (and then sees what that run did). Without Web Locks the same holds within a tab or the
  // worker (two contexts may then run side by side: prepareNextKey and checkOwnList decide on the state as stored).
  const locks = (globalThis as { navigator?: { locks?: LockManager } }).navigator?.locks;
  if (locks && typeof locks.request === "function") {
    let started = false;
    try {
      return (await locks.request("attest-unlock", wait ? {} : { ifAvailable: true }, async (lock) => {
        started = true;
        return lock ? fn() : null;
      })) as T | null;
    } catch (e) {
      if (started) throw e;
    }
  }
  if (!wait && runsHere.busy()) return null;
  return runsHere.run(fn);
}

/**
 * One automatic unlock run of this device (design 3.2 D): ask Attest what's pending (signed), check this device is
 * still on the account's signed list, then unlock what passes every check. At most until `deadline`.
 */
export async function runDeviceUnlock(opts: { deadline: number; wait?: boolean }): Promise<DeviceRunResult> {
  const first = await deviceState();
  if (!first) return { status: "none" };
  const r = await withLock(async (): Promise<DeviceRunResult> => {
    // Read again with the lock held: a run that held it meanwhile may have switched to the next key, recorded a newer
    // list version, or found this device off.
    const s = await deviceState();
    if (!s) return { status: "none" };
    let pending: PendingResponse & { list: (SignedDeviceList & { version: number }) | null; copyKeys?: string[] };
    try {
      pending = await json(await deviceFetch(s, "GET", "/api/unlock/pending"));
    } catch (e) {
      if (e instanceof DeviceOffError) {
        await forgetDevice({ reason: e.reason });
        return { status: "off", reason: e.message };
      }
      return { status: "error", message: e instanceof Error ? e.message : "pending" };
    }
    try {
      await checkOwnList(s, pending.list);
    } catch (e) {
      if (e instanceof DeviceOffError) {
        // Not on the account's list any more (turned off, lapsed, or the key reset): this device deletes its keys.
        await deviceFetch(s, "DELETE", "/api/unlock/device?reason=turned_off").catch(() => null);
        await forgetDevice({ reason: "not_listed" });
        return { status: "off", reason: e.message };
      }
      return { status: "error", message: e instanceof Error ? e.message : "list" };
    }
    const now = (await deviceState()) ?? s;
    const outcomes = await runUnlock(
      {
        api: {
          grant: async (agreementId, grants) => json<{ granted: string[] }>(await deviceFetch(now, "POST", "/api/unlock/grant", { agreementId, grants })),
          report: async (agreementId, report: UnlockReport) => {
            await deviceFetch(now, "POST", "/api/unlock/report", { agreementId, ...report });
          },
        },
        openDek: async (a) => {
          if (!a.copy) return null;
          const key = now.keys[a.copy.key];
          if (!key) return null;
          return openDeviceCopy(a.copy.wrapped, key, a.id);
        },
        directory: deviceDirectory(now),
        ages: deviceAges(now),
        deadline: opts.deadline,
        alarm: async (detail) => {
          await raiseUnlockAlarm(detail);
          await deviceFetch(now, "POST", "/api/unlock/alarm", { reason: "unlock", detail }).catch(() => null);
        },
      },
      pending
    );
    if (pending.copyKeys) await dropRetiredKeys(pending.copyKeys).catch(() => {});
    if (Date.now() < opts.deadline - 3000) await prepareNextKey((await deviceState()) ?? now).catch(() => {});
    return { status: "done", outcomes, recent: pending.recent, label: now.label, hideTitles: now.hideTitles, locale: now.locale };
  }, opts.wait === true);
  return r ?? { status: "done", outcomes: [], recent: [], label: first.label, hideTitles: first.hideTitles, locale: first.locale };
}
