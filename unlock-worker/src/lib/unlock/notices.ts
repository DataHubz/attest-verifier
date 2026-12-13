import type { Outcome, RecentUnlock } from "@/lib/unlock/run";

/**
 * The notifications a device shows after an unlock run (design 3.2 D, step 5), built from what Attest's API answered
 * and what the run did, never assumed. One per agreement, except "Unlocked for …", one per agreement and signers, so a
 * later unlock doesn't replace an earlier one in the notice centre (review F-16). A name the sender typed is shown next to
 * the address, never alone (review F-09). With `hideTitles` (D4), a lock screen shows "a document" instead of the title.
 * In the account's language as the app last stored it on this device, else the device's own (English, Spanish or
 * Brazilian Portuguese): the words are here, not in the app's catalogs, so the worker stays small. DOM-free (the
 * service worker uses it).
 */

export interface Notice {
  title: string;
  body: string;
  /** One notice per agreement. */
  tag: string;
  /** Where a tap goes. */
  url: string;
}

export type NoticeLocale = "en" | "es" | "pt-BR";
/** A stored language, else the device's (navigator.language): any Spanish is "es", any Portuguese "pt-BR". */
export function noticeLocale(stored: unknown, deviceLanguage?: string): NoticeLocale {
  if (stored === "en" || stored === "es" || stored === "pt-BR") return stored;
  const l = (deviceLanguage ?? "").toLowerCase();
  return l.startsWith("es") ? "es" : l.startsWith("pt") ? "pt-BR" : "en";
}

type Words = {
  and: string;
  aDelivery: string;
  aDocument: string;
  quoted: (t: string) => string;
  canOpen: (people: string) => string;
  canOpenSign: (people: string) => string;
  unlockedFor: (people: string) => string;
  unlockedForBy: (people: string, by: string) => string;
  checkKey: (p: string) => string;
  keyReset: (p: string, day: string | null) => string;
  keyChanged: (p: string) => string;
  keyUnconfirmed: (p: string) => string;
  tapToCheck: (why: string, doc: string) => string;
  didntUnlock: (doc: string) => string;
  didntUnlockBody: string;
  tapToFinish: (doc: string) => string;
  limitBody: string;
  laterBody: string;
  ready: (names: string, many: boolean, doc: string) => string;
  tapToUnlock: string;
  offTitle: string;
  offBody: string;
  errorTitle: string;
  errorBody: string;
  nothingTitle: string;
  nothingBody: string;
};

const WORDS: Record<NoticeLocale, Words> = {
  en: {
    and: "and",
    aDelivery: "a delivery",
    aDocument: "a document",
    quoted: (t) => `"${t}"`,
    canOpen: (people) => `${people} can open it now.`,
    canOpenSign: (people) => `${people} can open and sign it now.`,
    unlockedFor: (people) => `Unlocked for ${people}`,
    unlockedForBy: (people, by) => `Unlocked for ${people} by your ${by}`,
    checkKey: (p) => `Check ${p}'s key`,
    keyReset: (p, day) => `${p}'s key was reset${day ? ` on ${day}` : ""}.`,
    keyChanged: (p) => `${p}'s key isn't the one you used before.`,
    keyUnconfirmed: (p) => `Your device couldn't confirm when ${p}'s key was set up.`,
    tapToCheck: (why, doc) => `${why} Tap to check and unlock ${doc}.`,
    didntUnlock: (doc) => `Didn't unlock ${doc}`,
    didntUnlockBody: "Attest's record didn't match your copy. Nothing was shared. Tap for details.",
    tapToFinish: (doc) => `Tap to finish unlocking ${doc}`,
    limitBody: "This device unlocked many documents in a short time, so the rest wait for you.",
    laterBody: "It takes a moment longer than usual. Tap to open Attest, and it finishes there.",
    ready: (names, many, doc) => `${names} ${many ? "are" : "is"} ready for ${doc}`,
    tapToUnlock: "Tap to unlock it.",
    offTitle: "This device no longer unlocks documents",
    offBody: "It was turned off. You can turn it back on from your Security page.",
    errorTitle: "Tap to finish unlocking",
    errorBody: "A document is waiting to be unlocked for a new signer. Tap to open Attest, and it finishes there.",
    nothingTitle: "Nothing to unlock right now",
    nothingBody: "Attest asked this device to check, and nothing is waiting for a new signer.",
  },
  es: {
    and: "y",
    aDelivery: "un envío",
    aDocument: "un documento",
    quoted: (t) => `«${t}»`,
    canOpen: (people) => `${people} ya puede abrirlo.`,
    canOpenSign: (people) => `${people} ya puede abrirlo y firmarlo.`,
    unlockedFor: (people) => `Desbloqueado para ${people}`,
    unlockedForBy: (people, by) => `Desbloqueado para ${people} desde tu ${by}`,
    checkKey: (p) => `Revisa la clave de ${p}`,
    keyReset: (p, day) => `La clave de ${p} se restableció${day ? ` el ${day}` : ""}.`,
    keyChanged: (p) => `La clave de ${p} no es la que usaste antes.`,
    keyUnconfirmed: (p) => `Tu dispositivo no pudo confirmar cuándo se configuró la clave de ${p}.`,
    tapToCheck: (why, doc) => `${why} Toca para revisar y desbloquear ${doc}.`,
    didntUnlock: (doc) => `No se desbloqueó ${doc}`,
    didntUnlockBody: "El registro de Attest no coincidió con tu copia. No se compartió nada. Toca para ver los detalles.",
    tapToFinish: (doc) => `Toca para terminar de desbloquear ${doc}`,
    limitBody: "Este dispositivo desbloqueó muchos documentos en poco tiempo, así que el resto te espera.",
    laterBody: "Está tardando un poco más de lo normal. Toca para abrir Attest y se termina allí.",
    ready: (names, many, doc) => `${names} ${many ? "están listos" : "está listo"} para ${doc}`,
    tapToUnlock: "Toca para desbloquearlo.",
    offTitle: "Este dispositivo ya no desbloquea documentos",
    offBody: "Se desactivó. Puedes volver a activarlo desde tu página de Seguridad.",
    errorTitle: "Toca para terminar de desbloquear",
    errorBody: "Un documento espera que lo desbloquees para un nuevo firmante. Toca para abrir Attest y se termina allí.",
    nothingTitle: "No hay nada que desbloquear por ahora",
    nothingBody: "Attest le pidió a este dispositivo que revisara, y nada espera a un nuevo firmante.",
  },
  "pt-BR": {
    and: "e",
    aDelivery: "um envio",
    aDocument: "um documento",
    quoted: (t) => `“${t}”`,
    canOpen: (people) => `${people} já pode abri-lo.`,
    canOpenSign: (people) => `${people} já pode abri-lo e assiná-lo.`,
    unlockedFor: (people) => `Desbloqueado para ${people}`,
    unlockedForBy: (people, by) => `Desbloqueado para ${people} pelo seu ${by}`,
    checkKey: (p) => `Confira a chave de ${p}`,
    keyReset: (p, day) => `A chave de ${p} foi redefinida${day ? ` em ${day}` : ""}.`,
    keyChanged: (p) => `A chave de ${p} não é a que você usou antes.`,
    keyUnconfirmed: (p) => `Seu dispositivo não conseguiu confirmar quando a chave de ${p} foi configurada.`,
    tapToCheck: (why, doc) => `${why} Toque para conferir e desbloquear ${doc}.`,
    didntUnlock: (doc) => `Não foi possível desbloquear ${doc}`,
    didntUnlockBody: "O registro do Attest não correspondeu à sua cópia. Nada foi compartilhado. Toque para ver os detalhes.",
    tapToFinish: (doc) => `Toque para terminar de desbloquear ${doc}`,
    limitBody: "Este dispositivo desbloqueou muitos documentos em pouco tempo, então o restante espera por você.",
    laterBody: "Está demorando um pouco mais que o normal. Toque para abrir o Attest, e ele termina lá.",
    ready: (names, many, doc) => `${names} ${many ? "estão prontos" : "está pronto"} para ${doc}`,
    tapToUnlock: "Toque para desbloqueá-lo.",
    offTitle: "Este dispositivo não desbloqueia mais documentos",
    offBody: "Ele foi desativado. Você pode reativá-lo na sua página de Segurança.",
    errorTitle: "Toque para terminar de desbloquear",
    errorBody: "Um documento está esperando ser desbloqueado para um novo signatário. Toque para abrir o Attest, e ele termina lá.",
    nothingTitle: "Nada para desbloquear agora",
    nothingBody: "O Attest pediu a este dispositivo que verificasse, e nada está esperando por um novo signatário.",
  },
};

/** The worker's own notices, when a run didn't happen as usual. */
export function workerNotice(kind: "off" | "error" | "nothing", locale: NoticeLocale = "en"): Notice {
  const w = WORDS[locale];
  if (kind === "off") return { title: w.offTitle, body: w.offBody, tag: "unlock-device", url: "/dashboard/security" };
  if (kind === "error") return { title: w.errorTitle, body: w.errorBody, tag: "unlock-check", url: "/dashboard/agreements" };
  return { title: w.nothingTitle, body: w.nothingBody, tag: "unlock-check", url: "/dashboard/agreements" };
}

const who = (p: { name: string | null; email: string }) => (p.name && p.name.trim() && !p.name.includes("@") ? `${p.name.trim()} (${p.email})` : p.email);
const names = (list: string[], and: string) => (list.length <= 2 ? list.join(` ${and} `) : `${list.slice(0, -1).join(", ")} ${and} ${list[list.length - 1]}`);
const day = (iso: string | undefined, locale: NoticeLocale) =>
  // (A short month can end in a period, "1 de dez.": the sentence adds its own.)
  iso ? new Intl.DateTimeFormat(locale === "en" ? "en-US" : locale, { month: "short", day: "numeric", timeZone: "UTC" }).format(new Date(iso)).replace(/\.$/, "") : null;
/** An Attest Send delivery, served in an agreement's shape (src/lib/send/unlock.ts): its own page and words. */
const isDelivery = (id: string) => id.startsWith("dlv_");
const link = (id: string) => (isDelivery(id) ? `/dashboard/send/${encodeURIComponent(id)}` : `/dashboard/agreements?agreement=${encodeURIComponent(id)}`);

const unlockedTag = (agreementId: string, emails: string[]) => `unlocked-${agreementId}-${[...emails].map((e) => e.toLowerCase()).sort().join(",")}`;

export function noticesFor(outcomes: Outcome[], recent: RecentUnlock[], opts: { hideTitles: boolean; locale?: NoticeLocale }): Notice[] {
  const locale = opts.locale ?? "en";
  const w = WORDS[locale];
  const canNow = (id: string, people: string) => (isDelivery(id) ? w.canOpen(people) : w.canOpenSign(people));
  const doc = (title: string, id: string) => (opts.hideTitles ? (isDelivery(id) ? w.aDelivery : w.aDocument) : w.quoted(title));
  const out: Notice[] = [];
  const seen = new Set<string>();
  for (const o of outcomes) {
    const tag = `unlock-${o.agreementId}`;
    const url = link(o.agreementId);
    let n: Notice | null = null;
    if (o.kind === "unlocked") {
      const people = names(o.signers.map(who), w.and);
      n = { title: w.unlockedFor(people), body: opts.hideTitles ? canNow(o.agreementId, people) : `${o.title} · ${canNow(o.agreementId, people)}`, tag: unlockedTag(o.agreementId, o.signers.map((s) => s.email)), url };
    } else if (o.kind === "held") {
      const h = o.signers[0];
      const p = who(h);
      const why = h.reason === "reset" ? w.keyReset(p, day(h.at, locale)) : h.reason === "changed" ? w.keyChanged(p) : w.keyUnconfirmed(p);
      n = { title: w.checkKey(p), body: w.tapToCheck(why, doc(o.title, o.agreementId)), tag, url };
    } else if (o.kind === "refused") {
      n = { title: w.didntUnlock(doc(o.title, o.agreementId)), body: w.didntUnlockBody, tag, url };
    } else if (o.kind === "later" || o.kind === "limit") {
      n = { title: w.tapToFinish(doc(o.title, o.agreementId)), body: o.kind === "limit" ? w.limitBody : w.laterBody, tag, url };
    } else if (o.kind === "no_list" || o.kind === "no_copy") {
      n = { title: w.ready(names(o.signers.map(who), w.and), o.signers.length !== 1, doc(o.title, o.agreementId)), body: w.tapToUnlock, tag, url };
    }
    if (n && !seen.has(tag)) {
      seen.add(tag);
      out.push(n);
    }
  }
  for (const r of recent) {
    const tag = unlockedTag(r.agreementId, r.signers);
    if (seen.has(tag) || seen.has(`unlock-${r.agreementId}`)) continue;
    seen.add(tag);
    const people = names(r.signers, w.and);
    out.push({ title: r.by ? w.unlockedForBy(people, r.by) : w.unlockedFor(people), body: opts.hideTitles ? canNow(r.agreementId, people) : `${r.title} · ${canNow(r.agreementId, people)}`, tag, url: link(r.agreementId) });
  }
  return out;
}
