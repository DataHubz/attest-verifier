// Renderer determinism, on the pinned libraries: the fixture cases must render to the exact bytes Attest's app renders, with no active content
// left. Renderer v2 (test/renderer): a document with a script, an open action and named destinations; one with every
// kind of active content and links that aren't to the web; twenty signers with tiny fields and sixty steps; in each
// variant, the certificate too. Renderer v3 (test/renderer/v3): the same cases, a tester's agreement whose fields reach
// into the labels above them and sit on their lines, a field of every size the composer makes and smaller, turned,
// cropped and offset pages, pages whose content tries to change what follows it or leaves a text object, path, clip,
// marked content or compatibility section open, content in every filter and predictor pdf.js decodes, annotations of
// every kind (drawn as pdf.js prints them, or not), form fields whose appearance pdf.js generates (drawn as pdf.js draws
// them), encrypted documents, and files that can't be read or decrypted, each given a copy.
// Renderer v3's cases are rendered again with every built-in newer than ES2020 removed and a wrong Math.sumPrecise
// installed: the same bytes, so a browser without them re-makes the same copy.
// Renderer v4 (test/renderer/v4): renderer v3's pages in the agreement's language. In English it is renderer v3, byte
// for byte: every one of renderer v3's cases, without a language and with "en", renders to v3's expected bytes. Its own
// cases, in English, Spanish and Brazilian Portuguese (the tester's agreement in every variant with an audit trail of
// every kind of step, a field of every size and fields down to slivers where the stamp's text shrinks and leaves out
// its label, day and code, a document that isn't clean and its certificate, files whose pages can't be shown, an
// agreement on Base, one before its anchor and without a code, twenty signers and sixty steps), render to the exact
// bytes Attest's app makes, again without the recent built-ins; their text is in their language only, every character
// of every language's tables is printable in the font that draws it, and a language Attest doesn't print is refused.
// Renderer v5 (test/renderer/v5): renderer v4's pages with the audit trail's step access_granted saying "unlocked".
// Its tables are v4's but for that step; its cases (renderer v4's, with details naming v5) render to the exact bytes
// Attest's app makes, again without the recent built-ins; each one whose audit trail prints no access_granted step
// renders to renderer v4's exact bytes, and each one that prints it to other bytes, the step in v5's words and none in
// v4's; every character is printable, and a language Attest doesn't print is refused.
import { build } from "esbuild";
import { readFileSync, rmSync } from "node:fs";
import { createHash } from "node:crypto";
import { createRequire } from "node:module";
import path from "node:path";

const require = createRequire(import.meta.url);
const { PDFDocument } = require("pdf-lib");
// The renderers' bytes depend on these libraries: pinned exactly in package.json, and resolved at those versions.
const pkg = JSON.parse(readFileSync("package.json", "utf8"));
let pinned = 0;
for (const [name, version] of [["pdf-lib", "1.17.1"], ["@pdf-lib/fontkit", "1.1.1"], ["qrcode", "1.5.4"]]) {
  const resolved = JSON.parse(readFileSync(require.resolve(`${name}/package.json`), "utf8")).version;
  if (pkg.devDependencies[name] !== version || resolved !== version) { pinned++; console.log(`FAIL ${name}: package.json ${pkg.devDependencies[name]}, resolved ${resolved}, must be exactly ${version}`); }
}
console.log(`renderer libraries: ${3 - pinned}/3 pinned and resolved exactly`);
const fonts = { sans: readFileSync("src/fonts/instrument-sans-400.ttf"), bold: readFileSync("src/fonts/instrument-sans-600.ttf"), mono: readFileSync("src/fonts/jetbrains-mono-400.ttf"), noto: readFileSync("src/fonts/noto-sans-400.ttf"), notoBold: readFileSync("src/fonts/noto-sans-700.ttf") };
let failed = 0;
let total = 0;
for (const [version, dir] of [["v2", "test/renderer"], ["v3", "test/renderer/v3"]]) {
  const file = path.join(path.dirname(new URL(import.meta.url).pathname), `.renderer-${version}-${process.pid}.cjs`);
  // pdf-lib stays external, so the documents this test loads are of the same classes the renderer checks.
  await build({ entryPoints: [`src/renderer/${version}.ts`], bundle: true, platform: "node", format: "cjs", outfile: file, logLevel: "error", external: ["pdf-lib", "@pdf-lib/fontkit", "qrcode"] });
  const mod = require(file);
  rmSync(file);
  const render = version === "v2" ? mod.renderV2 : mod.renderV3;
  const { activeContent } = mod;
  const { cases } = JSON.parse(readFileSync(`${dir}/cases.json`, "utf8"));
  const expected = JSON.parse(readFileSync(`${dir}/expected.json`, "utf8"));
  let bad = 0;
  // The detector itself: the hostile original carries active content of every kind it looks for.
  // (For renderer v3 that document isn't clean, so its case is named notclean-hostile-full there.)
  const hostile = cases.find((c) => c.name === "hostile-full" || c.name === "notclean-hostile-full");
  const found = new Set(activeContent(await PDFDocument.load(Buffer.from(hostile.input.original, "base64"))));
  if (found.size < 8) { bad++; console.log(`FAIL ${version}: the detector finds only ${[...found].join(", ")} in the hostile original`); }
  for (const c of cases) {
    const own = { sans: new Uint8Array(fonts.sans), bold: new Uint8Array(fonts.bold), mono: new Uint8Array(fonts.mono), ...(version === "v3" ? { noto: new Uint8Array(fonts.noto), notoBold: new Uint8Array(fonts.notoBold) } : {}) };
    const input = { ...c.input, original: c.input.original === null ? null : new Uint8Array(Buffer.from(c.input.original, "base64")), fonts: own };
    const bytes = await render(input);
    const h = createHash("sha256").update(bytes).digest("hex");
    if (h !== expected[c.name]) { bad++; console.log(`FAIL ${version} ${c.name}: ${h}, expected ${expected[c.name]}`); }
    const left = activeContent(await PDFDocument.load(bytes));
    if (left.length) { bad++; console.log(`FAIL ${version} ${c.name}: active content left (${[...new Set(left)].join(", ")})`); }
  }
  console.log(`renderer ${version}: ${cases.length - bad}/${cases.length} byte for byte`);
  failed += bad;
  total += cases.length;
  if (version !== "v3") continue;
  // The chain the pages name (evidence v7 gives it in visibleCopy.chainId): Horizen's chain id, or none, gives the exact
  // expected bytes of every earlier copy; Base's gives other bytes, whose drawn text names Base and never Horizen.
  {
    const c = cases.find((x) => x.input.variant === "full" && x.input.agreement.anchorTxHash);
    const { PDFPage } = require("pdf-lib");
    const draw = PDFPage.prototype.drawText;
    const run = async (anchorChainId) => {
      const drawn = [];
      PDFPage.prototype.drawText = function (text, options) { drawn.push(String(text)); return draw.call(this, text, options); };
      try {
        const own = { sans: new Uint8Array(fonts.sans), bold: new Uint8Array(fonts.bold), mono: new Uint8Array(fonts.mono), noto: new Uint8Array(fonts.noto), notoBold: new Uint8Array(fonts.notoBold) };
        const bytes = await render({ ...c.input, agreement: { ...c.input.agreement, anchorChainId }, original: c.input.original === null ? null : new Uint8Array(Buffer.from(c.input.original, "base64")), fonts: own });
        return { h: createHash("sha256").update(bytes).digest("hex"), text: drawn.join(" ").replace(/\s+/g, " ") };
      } finally {
        PDFPage.prototype.drawText = draw;
      }
    };
    const horizen = await run(26514), base = await run(8453);
    const checks = [
      [horizen.h === expected[c.name], "chain 26514 renders the expected bytes"],
      [base.h !== expected[c.name], "chain 8453 renders other bytes"],
      [/Anchored on Base/.test(base.text) && /Base transaction 0x[0-9a-f]{64} recorded/.test(base.text) && /Any Base node confirms them/.test(base.text) && !/Horizen/i.test(base.text), "chain 8453 names Base, and never Horizen"],
      [/Anchored on Horizen/.test(horizen.text), "chain 26514 names Horizen"],
    ];
    for (const [ok, what] of checks) if (!ok) { failed++; console.log(`FAIL v3 ${c.name}: ${what}`); }
    console.log(`renderer v3, the anchor's chain on the pages: ${checks.filter(([ok]) => ok).length}/${checks.length} (${c.name})`);
  }
  // The same bytes in an older engine: every case again, with every built-in newer than ES2020 removed and
  // Math.sumPrecise present but wrong (renderer v3 sums glyph widths itself, as pdf.js's Math.sumPrecise does).
  const typed = Object.getPrototypeOf(Uint8Array.prototype);
  const recent = [
    [Math, "sumPrecise"], [Math, "f16round"], [String.prototype, "replaceAll"], [String.prototype, "at"], [String.prototype, "isWellFormed"], [String.prototype, "toWellFormed"],
    ...["at", "findLast", "findLastIndex", "toSorted", "toReversed", "toSpliced", "with"].map((k) => [Array.prototype, k]),
    ...["at", "findLast", "findLastIndex", "toSorted", "toReversed", "with"].map((k) => [typed, k]),
    [Uint8Array, "fromBase64"], [Uint8Array, "fromHex"], [Uint8Array.prototype, "toBase64"], [Uint8Array.prototype, "toHex"], [Uint8Array.prototype, "setFromBase64"], [Uint8Array.prototype, "setFromHex"],
    [Object, "hasOwn"], [Object, "groupBy"], [Map, "groupBy"], [Promise, "withResolvers"], [Promise, "try"], [Array, "fromAsync"], [globalThis, "structuredClone"], [RegExp, "escape"], [Error, "isError"],
    ...["union", "intersection", "difference", "symmetricDifference", "isSubsetOf", "isSupersetOf", "isDisjointFrom"].map((k) => [Set.prototype, k]),
    ...(globalThis.Iterator ? ["map", "filter", "take", "drop", "flatMap", "reduce", "toArray", "forEach", "some", "every", "find"].map((k) => [globalThis.Iterator.prototype, k]) : []),
  ];
  const saved = recent.filter(([o, k]) => Object.prototype.hasOwnProperty.call(o, k)).map(([o, k]) => [o, k, Object.getOwnPropertyDescriptor(o, k)]);
  for (const [o, k] of saved) delete o[k];
  Object.defineProperty(Math, "sumPrecise", { value: () => 1234.5, configurable: true, writable: true });
  let old = 0;
  try {
    for (const c of cases) {
      const own = { sans: new Uint8Array(fonts.sans), bold: new Uint8Array(fonts.bold), mono: new Uint8Array(fonts.mono), noto: new Uint8Array(fonts.noto), notoBold: new Uint8Array(fonts.notoBold) };
      const input = { ...c.input, original: c.input.original === null ? null : new Uint8Array(Buffer.from(c.input.original, "base64")), fonts: own };
      let h;
      try { h = createHash("sha256").update(await render(input)).digest("hex"); } catch (e) { h = String(e); }
      if (h !== expected[c.name]) { old++; console.log(`FAIL v3 ${c.name} without recent built-ins: ${h.slice(0, 120)}, expected ${expected[c.name]}`); }
    }
  } finally {
    delete Math.sumPrecise;
    for (const [o, k, d] of saved) Object.defineProperty(o, k, d);
  }
  console.log(`renderer v3 without the ${saved.length} built-ins newer than ES2020 this engine has, and a wrong Math.sumPrecise: ${cases.length - old}/${cases.length} byte for byte`);
  failed += old;
  total += cases.length;
}

// ---- Renderer v4 ---------------------------------------------------------------------------------------------
{
  const file = path.join(path.dirname(new URL(import.meta.url).pathname), `.renderer-v4-${process.pid}.cjs`);
  await build({ entryPoints: ["src/renderer/v4.ts"], bundle: true, platform: "node", format: "cjs", outfile: file, logLevel: "error", external: ["pdf-lib", "@pdf-lib/fontkit", "qrcode"] });
  const mod = require(file);
  rmSync(file);
  const { renderV4, activeContent, TEXT_V4, LOCALES_V4 } = mod;
  const own = () => ({ sans: new Uint8Array(fonts.sans), bold: new Uint8Array(fonts.bold), mono: new Uint8Array(fonts.mono), noto: new Uint8Array(fonts.noto), notoBold: new Uint8Array(fonts.notoBold) });
  const inputOf = (c, details) => ({ ...c.input, details: details ?? c.input.details, original: c.input.original === null ? null : new Uint8Array(Buffer.from(c.input.original, "base64")), fonts: own() });
  const sha = (b) => createHash("sha256").update(b).digest("hex");
  // 1. In English, renderer v3's bytes: every v3 case, without a language and with "en".
  const v3 = JSON.parse(readFileSync("test/renderer/v3/cases.json", "utf8")).cases;
  const v3expected = JSON.parse(readFileSync("test/renderer/v3/expected.json", "utf8"));
  let english = 0;
  for (const c of v3) {
    const { renderer: _r, ...rest } = c.input.details;
    for (const details of [{ ...rest, renderer: "attest.render.v4" }, { ...rest, renderer: "attest.render.v4", locale: "en" }]) {
      const h = sha(await renderV4(inputOf(c, details)));
      if (h !== v3expected[c.name]) { english++; console.log(`FAIL v4 in English ${c.name}${details.locale ? " (en)" : ""}: ${h}, expected renderer v3's ${v3expected[c.name]}`); }
    }
  }
  console.log(`renderer v4 in English: ${2 * v3.length - english}/${2 * v3.length} renderer v3 cases byte for byte (without a language and with "en")`);
  failed += english;
  total += 2 * v3.length;
  // 2. Its own cases, in each language.
  const { cases } = JSON.parse(readFileSync("test/renderer/v4/cases.json", "utf8"));
  const expected = JSON.parse(readFileSync("test/renderer/v4/expected.json", "utf8"));
  const { PDFPage } = require("pdf-lib");
  const draw = PDFPage.prototype.drawText;
  let bad = 0;
  const byLocale = {};
  for (const c of cases) {
    const drawn = [];
    PDFPage.prototype.drawText = function (text, options) { drawn.push(String(text)); return draw.call(this, text, options); };
    let bytes;
    try { bytes = await renderV4(inputOf(c)); } finally { PDFPage.prototype.drawText = draw; }
    if (sha(bytes) !== expected[c.name]) { bad++; console.log(`FAIL v4 ${c.name}: ${sha(bytes)}, expected ${expected[c.name]}`); }
    const left = activeContent(await PDFDocument.load(bytes));
    if (left.length) { bad++; console.log(`FAIL v4 ${c.name}: active content left (${[...new Set(left)].join(", ")})`); }
    const locale = c.input.details.locale || "en";
    (byLocale[locale] ??= []).push(drawn.join("\n"));
  }
  console.log(`renderer v4: ${cases.length - bad}/${cases.length} byte for byte, in ${Object.keys(byLocale).join(", ")}`);
  failed += bad;
  total += cases.length;
  // 3. Each language's pages say its words, and none of English's.
  const ENGLISH = ["Signed with Attest", "Certificate of completion", "Audit trail", "Sealed by DataHubz Attest", "verify at ", "Verify it yourself", "Signatures", "Zero-knowledge proofs", "Anchored on ", "The signed document", "Some PDF readers", "January", "September", "Trust the cryptography"];
  const checks = [];
  for (const l of LOCALES_V4) {
    const t = TEXT_V4[l];
    const text = (byLocale[l] || []).join("\n");
    const words = [t.stampLabel, t.certificate, t.auditTrail, t.verifyTitle, t.signatures, t.notClean, t.unreadable.title, t.verifyFooter, t.sealLine(null, "").split("  ·  ")[0]];
    checks.push([words.every((w) => text.includes(w)), `${l}: the pages print its words (${t.stampLabel}, ${t.certificate}, ${t.auditTrail}, ...)`]);
    if (l !== "en") checks.push([!ENGLISH.some((w) => text.includes(w)), `${l}: the pages print none of English's (${ENGLISH.filter((w) => text.includes(w)).join(", ") || "none"})`]);
  }
  // 4. Every character of every table is printable: in Helvetica's WinAnsi encoding for what the document's pages carry,
  // and in the certificate fonts for the rest (and every one is one charset-v3.ts lists).
  {
    const { PDFDocument: Doc, StandardFonts } = require("pdf-lib");
    const fontkit = require("@pdf-lib/fontkit");
    const doc = await Doc.create();
    doc.registerFontkit(fontkit);
    const helv = await doc.embedFont(StandardFonts.Helvetica), helvBold = await doc.embedFont(StandardFonts.HelveticaBold);
    const sets = await Promise.all([fonts.sans, fonts.bold, fonts.mono].map(async (b) => new Set((await doc.embedFont(new Uint8Array(b), { subset: true })).getCharacterSet())));
    const strings = (t) => {
      const sample = { completionHash: "c".repeat(64), tx: "0x" + "d".repeat(64), chain: "Horizen" };
      const fns = [t.utc("2026", 3, 28, "12:00:00"), ...Array.from({ length: 12 }, (_, k) => t.utc("2026", k + 1, 28, "12:00:00") + t.day("2026", k + 1, 28)), t.untitled("agr_x"), t.partiesValue(1), t.partiesValue(3), t.anchoredOn("Base"), t.signedOn("x"), t.ring("HORIZEN"), t.ring("BASE"), ...Object.values(t.events).map((f) => f("x")), ...t.steps(true, "e".repeat(64), sample).flat(), ...t.steps(false, "e".repeat(64), { ...sample, tx: null }).flat()];
      return [...fns, ...Object.values(t).filter((v) => typeof v === "string"), ...Object.values(t.unreadable).filter((v) => typeof v === "string")];
    };
    const onPages = (t) => [t.stampLabel, t.initialsLabel, t.sealLine("ATT-0000-0000", "https://attest.datahubz.com/v/x"), t.notClean, t.unreadable.title, t.unreadable.password, t.unreadable.unsupported, t.unreadable.damaged, t.unreadable.attached("e", true), ...Array.from({ length: 12 }, (_, k) => `${t.day("2026", k + 1, 28)} UTC`)];
    const enc = (f, s) => { try { f.encodeText(s); return true; } catch { return false; } };
    for (const l of LOCALES_V4) {
      const t = TEXT_V4[l];
      const missing = new Set();
      for (const s of onPages(t)) if (!enc(helv, s) || !enc(helvBold, s)) missing.add(s);
      for (const s of strings(t)) for (const ch of s) if (!sets.every((set) => set.has(ch.codePointAt(0)))) missing.add(ch);
      checks.push([missing.size === 0, `${l}: every character is printable in the font that draws it${missing.size ? ` (not: ${[...missing].join(" | ").slice(0, 200)})` : ""}`]);
    }
  }
  // 5. A language Attest doesn't print is refused, never guessed.
  for (const locale of ["fr", "EN", "pt-br", "", null, 1]) {
    const c = cases.find((x) => x.name.endsWith("lan-pages"));
    const refused = await renderV4(inputOf(c, { ...c.input.details, locale })).then(() => false, () => true);
    checks.push([refused, `a language Attest doesn't print (${JSON.stringify(locale)}) is refused`]);
  }
  for (const [ok, what] of checks) if (!ok) { failed++; console.log(`FAIL v4: ${what}`); }
  console.log(`renderer v4, its words: ${checks.filter(([ok]) => ok).length}/${checks.length}`);
  total += checks.length;
  // 6. The same bytes in an older engine (as for renderer v3 above).
  const typed = Object.getPrototypeOf(Uint8Array.prototype);
  const recent = [
    [Math, "sumPrecise"], [Math, "f16round"], [String.prototype, "replaceAll"], [String.prototype, "at"], [String.prototype, "isWellFormed"], [String.prototype, "toWellFormed"],
    ...["at", "findLast", "findLastIndex", "toSorted", "toReversed", "toSpliced", "with"].map((k) => [Array.prototype, k]),
    ...["at", "findLast", "findLastIndex", "toSorted", "toReversed", "with"].map((k) => [typed, k]),
    [Uint8Array, "fromBase64"], [Uint8Array, "fromHex"], [Uint8Array.prototype, "toBase64"], [Uint8Array.prototype, "toHex"], [Uint8Array.prototype, "setFromBase64"], [Uint8Array.prototype, "setFromHex"],
    [Object, "hasOwn"], [Object, "groupBy"], [Map, "groupBy"], [Promise, "withResolvers"], [Promise, "try"], [Array, "fromAsync"], [globalThis, "structuredClone"], [RegExp, "escape"], [Error, "isError"],
    ...["union", "intersection", "difference", "symmetricDifference", "isSubsetOf", "isSupersetOf", "isDisjointFrom"].map((k) => [Set.prototype, k]),
    ...(globalThis.Iterator ? ["map", "filter", "take", "drop", "flatMap", "reduce", "toArray", "forEach", "some", "every", "find"].map((k) => [globalThis.Iterator.prototype, k]) : []),
  ];
  const saved = recent.filter(([o, k]) => Object.prototype.hasOwnProperty.call(o, k)).map(([o, k]) => [o, k, Object.getOwnPropertyDescriptor(o, k)]);
  for (const [o, k] of saved) delete o[k];
  Object.defineProperty(Math, "sumPrecise", { value: () => 1234.5, configurable: true, writable: true });
  let old = 0;
  try {
    for (const c of cases) {
      let h;
      try { h = sha(await renderV4(inputOf(c))); } catch (e) { h = String(e); }
      if (h !== expected[c.name]) { old++; console.log(`FAIL v4 ${c.name} without recent built-ins: ${h.slice(0, 120)}`); }
    }
  } finally {
    delete Math.sumPrecise;
    for (const [o, k, d] of saved) Object.defineProperty(o, k, d);
  }
  console.log(`renderer v4 without the ${saved.length} built-ins newer than ES2020 this engine has, and a wrong Math.sumPrecise: ${cases.length - old}/${cases.length} byte for byte`);
  failed += old;
  total += cases.length;
}

// ---- Renderer v5 ---------------------------------------------------------------------------------------------
{
  const load = async (version) => {
    const file = path.join(path.dirname(new URL(import.meta.url).pathname), `.renderer-${version}b-${process.pid}.cjs`);
    await build({ entryPoints: [`src/renderer/${version}.ts`], bundle: true, platform: "node", format: "cjs", outfile: file, logLevel: "error", external: ["pdf-lib", "@pdf-lib/fontkit", "qrcode"] });
    const mod = require(file);
    rmSync(file);
    return mod;
  };
  const v4 = await load("v4");
  const { renderV5, activeContent, TEXT_V5, LOCALES_V5 } = await load("v5");
  const own = () => ({ sans: new Uint8Array(fonts.sans), bold: new Uint8Array(fonts.bold), mono: new Uint8Array(fonts.mono), noto: new Uint8Array(fonts.noto), notoBold: new Uint8Array(fonts.notoBold) });
  const inputOf = (c, details) => ({ ...c.input, details: details ?? c.input.details, original: c.input.original === null ? null : new Uint8Array(Buffer.from(c.input.original, "base64")), fonts: own() });
  const sha = (b) => createHash("sha256").update(b).digest("hex");
  const { cases } = JSON.parse(readFileSync("test/renderer/v5/cases.json", "utf8"));
  const expected = JSON.parse(readFileSync("test/renderer/v5/expected.json", "utf8"));
  const { PDFPage } = require("pdf-lib");
  const draw = PDFPage.prototype.drawText;
  const drawing = async (render) => {
    const drawn = [];
    PDFPage.prototype.drawText = function (text, options) { drawn.push(String(text)); return draw.call(this, text, options); };
    try { return { bytes: await render(), drawn }; } finally { PDFPage.prototype.drawText = draw; }
  };
  // 1. Its own cases, in each language, and against renderer v4.
  let bad = 0, sameAsV4 = 0, withStep = 0;
  const byLocale = {};
  for (const c of cases) {
    const five = await drawing(() => renderV5(inputOf(c)));
    if (sha(five.bytes) !== expected[c.name]) { bad++; console.log(`FAIL v5 ${c.name}: ${sha(five.bytes)}, expected ${expected[c.name]}`); }
    const left = activeContent(await PDFDocument.load(five.bytes));
    if (left.length) { bad++; console.log(`FAIL v5 ${c.name}: active content left (${[...new Set(left)].join(", ")})`); }
    const locale = c.input.details.locale || "en";
    (byLocale[locale] ??= []).push(five.drawn.join("\n"));
    const four = await drawing(() => v4.renderV4(inputOf(c, { ...c.input.details, renderer: "attest.render.v4" })));
    const steps = (c.input.trail || []).filter(([type]) => type === "access_granted").map(([, , who]) => who ?? TEXT_V5[locale].theSender);
    if (!steps.length) {
      if (sha(four.bytes) !== sha(five.bytes)) { bad++; console.log(`FAIL v5 ${c.name}: no access_granted step, but other bytes than renderer v4's`); } else sameAsV4++;
    } else {
      const oldWords = steps.map((w) => v4.TEXT_V4[locale].events.access_granted(w)), newWords = steps.map((w) => TEXT_V5[locale].events.access_granted(w));
      const swapped = four.drawn.map((x) => (oldWords.includes(x) ? newWords[oldWords.indexOf(x)] : x));
      const ok = sha(four.bytes) !== sha(five.bytes) && newWords.every((w) => five.drawn.includes(w)) && !oldWords.some((w) => five.drawn.includes(w)) && swapped.join("\n") === five.drawn.join("\n");
      if (!ok) { bad++; console.log(`FAIL v5 ${c.name}: the access_granted step isn't the only thing drawn differently from renderer v4`); } else withStep++;
    }
  }
  console.log(`renderer v5: ${cases.length - bad}/${cases.length} cases as expected, in ${Object.keys(byLocale).join(", ")} (${sameAsV4} without an access_granted step are renderer v4's bytes; ${withStep} with one draw everything as v4 does but that step, in v5's words)`);
  failed += bad;
  total += cases.length;
  // 2. Its tables are v4's but for the access_granted step, and every character is printable.
  const checks = [];
  const flat = (t) => {
    const sample = { completionHash: "c".repeat(64), tx: "0x" + "d".repeat(64), chain: "Horizen" };
    const out = {};
    for (const [k, v] of Object.entries(t)) {
      if (typeof v === "string") out[k] = v;
      else if (k === "events" || k === "unreadable") for (const [e, f] of Object.entries(v)) out[`${k}.${e}`] = typeof f === "function" ? f("Lan Hoàng", true) : String(f);
      else if (k === "steps") out[k] = JSON.stringify([v(true, "e", sample), v(false, "e", { ...sample, tx: null })]);
      else if (k === "utc") out[k] = Array.from({ length: 12 }, (_, i) => v("2026", i + 1, 28, "12:00:00")).join("|");
      else if (k === "day") out[k] = Array.from({ length: 12 }, (_, i) => v("2026", i + 1, 28)).join("|");
      else if (k === "sealLine") out[k] = v("ATT-0000-0000", "u") + v(null, "u");
      else if (k === "partiesValue") out[k] = v(1) + v(3);
      else out[k] = v("x");
    }
    return out;
  };
  for (const l of LOCALES_V5) {
    const a = flat(v4.TEXT_V4[l]), b = flat(TEXT_V5[l]);
    const changed = [...new Set([...Object.keys(a), ...Object.keys(b)])].filter((k) => a[k] !== b[k]);
    checks.push([changed.length === 1 && changed[0] === "events.access_granted", `${l}: renderer v5's words are v4's but for the access_granted step (${changed.join(", ")})`]);
    checks.push([/desbloquead|unlocked/i.test(TEXT_V5[l].events.access_granted("x")), `${l}: the access_granted step says it was unlocked ("${TEXT_V5[l].events.access_granted("{who}")}")`]);
  }
  {
    const { PDFDocument: Doc } = require("pdf-lib");
    const fontkit = require("@pdf-lib/fontkit");
    const doc = await Doc.create();
    doc.registerFontkit(fontkit);
    const sets = await Promise.all([fonts.sans, fonts.bold, fonts.mono].map(async (b) => new Set((await doc.embedFont(new Uint8Array(b), { subset: true })).getCharacterSet())));
    for (const l of LOCALES_V5) {
      const missing = new Set();
      for (const s of Object.values(TEXT_V5[l].events).map((f) => f("x"))) for (const ch of s) if (!sets.every((set) => set.has(ch.codePointAt(0)))) missing.add(ch);
      checks.push([missing.size === 0, `${l}: every character of the audit trail's steps is printable in the certificate fonts${missing.size ? ` (not: ${[...missing].join(" | ")})` : ""}`]);
    }
  }
  // 3. A language Attest doesn't print is refused, never guessed.
  for (const locale of ["fr", "EN", "pt-br", "", null, 1]) {
    const c = cases.find((x) => x.name.endsWith("lan-pages"));
    const refused = await renderV5(inputOf(c, { ...c.input.details, locale })).then(() => false, () => true);
    checks.push([refused, `a language Attest doesn't print (${JSON.stringify(locale)}) is refused`]);
  }
  for (const [ok, what] of checks) if (!ok) { failed++; console.log(`FAIL v5: ${what}`); }
  console.log(`renderer v5, its words: ${checks.filter(([ok]) => ok).length}/${checks.length}`);
  total += checks.length;
  // 4. The same bytes in an older engine (as for renderers v3 and v4 above).
  const typed = Object.getPrototypeOf(Uint8Array.prototype);
  const recent = [
    [Math, "sumPrecise"], [Math, "f16round"], [String.prototype, "replaceAll"], [String.prototype, "at"], [String.prototype, "isWellFormed"], [String.prototype, "toWellFormed"],
    ...["at", "findLast", "findLastIndex", "toSorted", "toReversed", "toSpliced", "with"].map((k) => [Array.prototype, k]),
    ...["at", "findLast", "findLastIndex", "toSorted", "toReversed", "with"].map((k) => [typed, k]),
    [Uint8Array, "fromBase64"], [Uint8Array, "fromHex"], [Uint8Array.prototype, "toBase64"], [Uint8Array.prototype, "toHex"], [Uint8Array.prototype, "setFromBase64"], [Uint8Array.prototype, "setFromHex"],
    [Object, "hasOwn"], [Object, "groupBy"], [Map, "groupBy"], [Promise, "withResolvers"], [Promise, "try"], [Array, "fromAsync"], [globalThis, "structuredClone"], [RegExp, "escape"], [Error, "isError"],
    ...["union", "intersection", "difference", "symmetricDifference", "isSubsetOf", "isSupersetOf", "isDisjointFrom"].map((k) => [Set.prototype, k]),
    ...(globalThis.Iterator ? ["map", "filter", "take", "drop", "flatMap", "reduce", "toArray", "forEach", "some", "every", "find"].map((k) => [globalThis.Iterator.prototype, k]) : []),
  ];
  const saved = recent.filter(([o, k]) => Object.prototype.hasOwnProperty.call(o, k)).map(([o, k]) => [o, k, Object.getOwnPropertyDescriptor(o, k)]);
  for (const [o, k] of saved) delete o[k];
  Object.defineProperty(Math, "sumPrecise", { value: () => 1234.5, configurable: true, writable: true });
  let old = 0;
  try {
    for (const c of cases) {
      let h;
      try { h = sha(await renderV5(inputOf(c))); } catch (e) { h = String(e); }
      if (h !== expected[c.name]) { old++; console.log(`FAIL v5 ${c.name} without recent built-ins: ${h.slice(0, 120)}`); }
    }
  } finally {
    delete Math.sumPrecise;
    for (const [o, k, d] of saved) Object.defineProperty(o, k, d);
  }
  console.log(`renderer v5 without the ${saved.length} built-ins newer than ES2020 this engine has, and a wrong Math.sumPrecise: ${cases.length - old}/${cases.length} byte for byte`);
  failed += old;
  total += cases.length;
}
process.exit(failed || pinned ? 1 : 0);
