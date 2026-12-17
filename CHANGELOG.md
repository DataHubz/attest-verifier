# Changelog

## 1.9.0 (2026-12-17)

The audit trail says "unlocked": renderer v5.

- Renderer v5 (`attest.render.v5`, `src/renderer/v5.ts`, byte for byte the one Attest's app seals with): renderer v4's pages, with one step of the audit trail in new words. The step for a document unlocked for a signer (`access_granted`), which renderer v4 prints as "Document released to {who}, end-to-end encrypted", «Entregado a {who}, cifrado de extremo a extremo» and "Liberado para {who}, criptografado de ponta a ponta", says what Attest's app calls it: "Document unlocked for {who}, end-to-end encrypted", «Documento desbloqueado para {who}, cifrado de extremo a extremo» and "Documento desbloqueado para {who}, criptografado de ponta a ponta". Every other word, the dates, the layout, the fonts, the document check and its protection are renderer v4's, so v5's pages differ from v4's only on an audit trail page that prints that step.
- Its copies and certificates carry evidence v7, as renderer v4's do, re-made with the renderer the anchored details name. A v5 or v6 record that names renderer v5 fails. The details' `locale` must be one of the three for renderers v4 and v5, and absent for renderers v2 and v3.
- Renderers v2, v3 and v4 are unchanged: an agreement completed with any of them verifies here exactly as in 1.8.0.
- `npm test` also renders renderer v5's fixtures (`test/renderer/v5/`, renderer v4's cases with details naming v5) in English, Spanish and Portuguese to the exact bytes Attest's app makes, again without the built-ins newer than ES2020; renders each with renderer v4 too and checks that the cases whose audit trail prints no `access_granted` step are v4's exact bytes, and that the others draw everything as v4 does but that step, in v5's words; checks that v5's tables are v4's but for that step, that every character of the audit trail is printable, and that a language Attest doesn't print is refused. Renderer v4's fixtures (`test/renderer/v4/`) are regenerated from the app's current cases (fields from the 132 by 36 point minimum); renderer v4 itself is unchanged.

Attest serves this release, and completes agreements with renderer v5, only once its build is anchored by Attest's platform organization: until then it serves 1.8.0 and completes with renderer v4.

## 1.8.0 (2026-12-13)

Signed copies in Spanish and Brazilian Portuguese: renderer v4, and this verifier in English, Spanish and Portuguese.

- Renderer v4 (`attest.render.v4`, `src/renderer/v4.ts`, byte for byte the one Attest's app seals with): renderer v3's pages, with everything Attest prints in the agreement's language, which the completion details name in a new member, `locale` ("en", "es" or "pt-BR"; none is English): the stamp's label ("Firmado con Attest", "Assinado com Attest") and day, the seal line, the note on a document that isn't clean, the page of a document whose pages can't be shown, the certificate of completion, the seal's ring, the audit trail and the page on verifying it without Attest. Dates use the renderer's own month names, so every engine makes the same bytes. Layout, fonts, the document check and its protection are renderer v3's, unchanged; the stamp's text shrinks and leaves out the label, the day and the code by v3's rules, measured in each language's words. In English, renderer v4 makes exactly renderer v3's bytes.
- Its copies and certificates carry evidence v7, re-made with the renderer the anchored details name. A v5 or v6 record that names renderer v4 fails. The details' `locale` must be one of the three for renderer v4, and absent for renderers v2 and v3 (Attest never records one for them).
- The verifier's own page is in English, Spanish and Portuguese: the visitor's browser language among the three, a switcher at the top, and the language of a loaded record whose details name one, unless the visitor chose. Results switch language without being checked again. The messages are in `src/ui-text.js`, keyed by their English text; a few low-level reasons (a PDF structure's exact fault, a node's error) stay in English. No check reads the page's language. The page is about 0.21 MB larger.
- `npm test` also renders renderer v4's fixtures (`test/renderer/v4/`) in English, Spanish and Portuguese to the exact bytes Attest's app makes (the tester's agreement in every variant with every kind of audit step, a field of every size and fields down to slivers where the stamp's text shrinks away, a document that isn't clean and its certificate, files whose pages can't be shown, an agreement on Base, one before its anchor and without a code, twenty signers and sixty steps), again without the built-ins newer than ES2020; renders every renderer v3 case with renderer v4 in English and gets v3's bytes; checks that each language's pages carry its words and none of English's, that every character of every language is printable in the font that draws it, and that a language Attest doesn't print is refused. The same fixtures render to the same bytes in the built page in Chromium, WebKit and Firefox.

Attest serves this release, and completes agreements with renderer v4, only once its build is anchored by Attest's platform organization: until then it serves 1.7.1 and completes with renderer v3.

## 1.7.1 (2026-10-25)

Agreement proofs made since Attest anchors on Base verify here, and a proof against a root of its own fails.

- An agreement proof's record (the root it proves against) is read on the chain its evidence names. 1.7.0 read that transaction on Horizen whatever the evidence named, so every proof whose root is anchored on Base (chain 8453), as every proof made since October 24, 2026 is, failed with "the transaction its evidence names doesn't anchor it on Attest's registry". A root anchor that names no chain is read on Horizen, as before, and one that names any chain but Base or Horizen still fails..
- A proof against a root of its own fails. Anyone can prove membership in a tree they made; a proof is Attest's only when the root it proves against is anchored by Attest. A root whose evidence names its transaction, or Horizen (which anchors nothing new), and isn't anchored there is reported as not anchored, a failed check, where 1.7.0 reported it as not anchored yet and the record as not verified yet. A root whose evidence names neither still waits, since a proof can be downloaded minutes before its root's anchor.
- A proof's claim ("… signed an agreement, completed on …") heads the page only once every check holds, its anchor included, and settled when it is proven from Horizen. 1.7.0 showed it whenever the emails matched the proof, above a verdict that said the record didn't verify, or not yet.
- A passkey signature that doesn't hold says why, in words (it signs a different statement than this one, it wasn't made on Attest's site, it was made for another site, the signer or holder wasn't present and verified, its key type isn't one this verifier checks, or the signature doesn't match their passkey), where 1.7.0 listed the parts of the check as JSON.
- `npm test` checks proofs whose root is anchored by a named Base transaction, a Base transaction that anchors another root, roots of their own that name Horizen or a transaction, a root with no anchor yet, which waits and claims nothing, a root anchored on Horizen and proven from the proof it carries, one whose dispute game hasn't resolved, and a proof that reveals another date.

## 1.7.0 (2026-10-24)

Attest anchors on Base, and every record it anchored on Horizen stays verifiable after Horizen stops (November 5, 2026, 18:00 UTC).

- Base (chain 8453) is the current chain: AttestRegistryV3 on Base (`0xa4B9c8FaEcF6adAed5bDc6136D3AB55F8791B80e`, the same code as on Horizen) is pinned, with the same registry authority and platform wallet. An anchor on Base is checked as anchors on Horizen were: read from a Base node (its public nodes, or one entered on the page), by an Attest wallet registered on Base.
- Horizen (chain 26514) is a historical chain. An anchor on Horizen is proven from Horizen's state: a proof of Attest's registries at a Horizen block (`src/horizen-proof.mts`, byte for byte the proof code of Attest's Horizen archive), checked from the block header to the storage slot, and the block's output root checked against the dispute game Horizen posted to Base, through the pinned portal and factory, of the pinned permissioned type, resolved in the defender's favor and not blacklisted. A game still in progress is reported as pending until it resolves.
- Where a Horizen anchor is read: the proof the record carries, a Horizen node while one answers (the page takes one), or Attest's archive of Horizen proofs for files sealed before they carried one, checked exactly like a carried proof.
- Values with no transaction (issuer keys, revocations, status changes, contexts, verifier builds, agreements and their pages) are looked up on Base, then in Horizen's history. The verifiers attached to earlier signed copies, anchored on Horizen, are checked the same way.
- Evidence v3 (receipts, certificates, Proof Cards, agreement proofs, Analytics) and agreement evidence v7: anchors on Base, and the `horizen` proof. A v7 agreement's pages are re-made with the renderer its anchored details name. Earlier releases report these as a newer format.
- Renderers v2 and v3 name the record's own chain: given `agreement.anchorChainId` 8453, the pages say Base where they said Horizen (the seal's ring, the "Anchored on" fact, the anchor step); given none or 26514 they render the same bytes as before, so every earlier copy re-makes exactly. A v7 agreement names its pages' chain in `visibleCopy.chainId`, which must be Base or Horizen and the signed state's anchor chain; v5 and v6 records always render Horizen. `npm test` checks both: every earlier fixture byte for byte, and a copy on Base that names Base and never Horizen.
- Explorer links point at each chain's explorer; no result depends on one.
- `npm test` also checks Horizen proofs taken from Attest's archive (`test/horizen.mjs`): valid ones verify; a changed node, header, value or slot, another account, another game, type or chain, a challenged or blacklisted game are refused; a pending game is reported as pending.

## 1.6.0 (2026-10-17)

The signing viewer and renderer share explicit 1,000-level XFA path and value-text limits, so deeply nested fields are omitted consistently across browsers. Regression cases cover both sides of the limit, multiple values, and the reviewer's 20,000-level field.

Signed copies whose stamps and entries stay inside their fields, on the page as it is shown, whatever the document's own content does: renderer v3, and evidence v6 for the copies it makes.

- Renderer v3 (`attest.render.v3`, `src/renderer/v3.ts`, byte for byte the one Attest's app seals with): everything drawn for an entry stays inside the field the sender placed. A signature's stamp no longer grows past a small field (renderer v2 grew it to 120 by 30 points about the field's center, over the document around it); its bracket, signature, label, code and day sit in a band along the bottom of the field, clear of its edges, with the QR code at the right, 18 to 24 points and never above the band; the stamp's text is at least 4 points, and small fields leave out the label, the day and the code, in that order, rather than set them smaller. Signature images are fitted by their ink. Text entries wrap or shrink to fit their field.
- The page as shown: fields land on the CropBox within the MediaBox, turned by `/Rotate`, at `/UserUnit`, as pdf.js shows the page to the sender and signer, and stamps, entries and the seal line are drawn upright on it. Renderer v2 placed fields on the MediaBox from its origin, unturned.
- Every document is read exactly as pdf.js reads it for the signer: its cross-reference tables and streams, which definition of an object wins, its reconstruction of a damaged file, its decryption and its page tree. The copy is made only from the objects pdf.js read, so an object defined again elsewhere in the file can't change what it shows, and a damaged file pdf.js draws is drawn.
- Every document is signed, in two tiers. Every document gets the original attached exactly as signed, which this verifier checks against its anchored fingerprint and offers as signed. A clean document (one renderer v3 can prove every reader shows the same way: one unambiguous grammar, an allowlisted set of operators, each stream balanced on its own, no path left open and no text stroked, content in the five filters v3 decodes, no optional content, its own fonts or the standard ones, images in filters every reader decodes, no annotation but links and invisible signatures, plainly sized and turned pages; FORMAT.md lists every rule) gets a copy whose pages show exactly what pdf.js showed the signer, with Attest's layer on top, drawn as one form XObject so nothing in it can move, hide, stretch or cover what Attest draws; tested in pdf.js, PDFium, MuPDF, Poppler, Ghostscript and Apple PDFKit against what pdf.js showed the signer, on the reviews' attacks and on a corpus of everyday PDFs (Adobe Acrobat wasn't tested). Any other document gets the best protection v3 can give (none of its content bytes kept as they were: every content stream decoded, read and run as pdf.js runs it and written back closed off, each page's in its own form; annotations and form fields drawn as pdf.js prints them; only what pdf.js showed of optional content, with no optional content left in the copy) and a note at the foot of its pages and on the certificate: "Some PDF readers may display parts of this document differently. Attest's verifier shows exactly what was signed." This verifier says the same for such a copy, verifies the document as signed, and offers it. Renderer v2 drew after the page's content, so a page ending in an extra restore and a transform, text mode, clip or scaling changed every stamp after it.
- What people typed is printed with a glyph for every character: on one line (line breaks become spaces), composed, in Helvetica, Instrument Sans or Noto Sans (embedded, cut to Latin, Greek, Cyrillic and Vietnamese: `src/renderer/charset-v3.ts`), and any other character as U+FFFD; a title with such a character is shown as "Untitled agreement (title not printable)" with the agreement's id. Renderer v2 could draw missing glyphs and start new lines below a field.
- The certificate pages say a party can prove they signed "and the date it was completed", what a Share proof shows, and that a PDF reader's attachments panel lists the attached files. Everything else is drawn as by renderer v2.
- Encrypted documents: one encrypted with the standard security handler and an empty user password (an owner password only, as government forms are protected: RC4 40 to 128 bits, AES-128, AES-256 revisions 5 and 6) is decrypted exactly as pdf.js decrypts it for the signer (`src/renderer/decrypt-v3.ts`), then checked and drawn as any other: clean when its content is, and its copy carries no encryption. One that opens only with a user password, or is encrypted in a way pdf.js doesn't open, gets a copy whose page says so plainly and that the original is attached and verifies.
- Form fields show every value the signer saw: where pdf.js generates a field's appearance (NeedAppearances, or a value only in the form's XFA dataset, as USCIS forms carry them), the copy draws the content pdf.js generates, operator for operator (`src/renderer/fields-v3.ts`, with pdf.js's font tables in `src/renderer/fonts-data-v3.ts`): text, comb, multiline, combo and list boxes, checkboxes and radio buttons, with the DA's font, size or fitted size, alignment, MK border, background and rotation. A value the field's font can't encode is drawn in Noto Sans.
- Evidence v6: the evidence of copies and certificates whose pages renderer v3 made, the same as v5 with renderer v3 named in the completion details and the visible copy. The verifier re-makes their pages with renderer v3 and compares them byte for byte. A v5 record must name renderer v2, a v6 record renderer v3: Attest's agreement anchor binds the details, so pages can't be moved to another renderer. An agreement keeps the renderer it was completed with, so copies of agreements completed with renderer v2 stay v5 and verify as before.
- Earlier releases report a v6 record as a newer format and point to this release, as they do for any format they don't read; they never report it as failed.
- `npm test` also renders renderer v3's fixtures (`test/renderer/v3/`) to the exact bytes Attest's app makes: renderer v2's cases, a tester's agreement whose fields reach into the labels above them and sit on their lines, a field of every size Attest's field placer makes and smaller, turned, cropped and offset pages, the reviews' attacks, content in every filter and predictor renderer v3 decodes, annotations of every kind, form fields pdf.js draws itself (of every type, with and without NeedAppearances, from an XFA dataset, and the USCIS I-864), and entries in every script v3 prints and some it doesn't; including the reviews' attacks and files that can't be read or decrypted, every one of which gets a copy. The same cases render to the same bytes in Chromium, WebKit and Firefox, and again with every built-in newer than ES2020 removed (renderer v3 uses none: it sums glyph widths itself, exactly, where pdf.js uses Math.sumPrecise). Renderer v2's fixtures are unchanged, and `npm test` fails unless pdf-lib, @pdf-lib/fontkit and qrcode are pinned and resolved at exactly 1.17.1, 1.1.1 and 1.5.4, whose output the renderers' bytes depend on.
- The page is about 0.36 MB larger: it carries Noto Sans for renderer v3.

Attest serves this release, and completes agreements with renderer v3, only once its build is anchored by Attest's platform organization: until then it serves 1.5.0 and completes with renderer v2.

## 1.5.0 (2026-10-12)

Signed copies from protocol v5: the verifier re-makes the pages you see from what was signed, and the record names people only by name.

- Evidence v5: the verifier re-makes a signed copy's visible pages with Attest's deterministic renderer (`attest.render.v2`, carried in the page with its fonts) from the original document, every signer's signed statement and entries, the signed state and Attest's anchored completion details, and compares them byte for byte with the copy. Pages drawn with anything else fail, and the verifier offers the pages as signed. The same pages render to the same bytes in Chromium, WebKit and Firefox.
- Statements v3 name each signer by a salted commitment, sign where their entries appear (`layoutSha256`) and commit to the signer's own encryption key. Signed state v3 lists signers by commitment with the SHA-256 of each statement. Attest's agreement anchor v2 also binds the completion details the pages print.
- Names only: a v5 copy, its evidence and its pages carry no email and no salt, and no zero-knowledge proof (a proof reveals its party's email; each party shares it from the proof's page).
- The renderer draws the document without anything that runs or attaches: it visits every object of the original and removes scripts (including those chained after a link), launches, form submissions, media, open and additional actions, XFA, attached files and portfolios, keeps links within the document and to web pages, drops every object nothing refers to any more, and refuses to finish if anything active is left. The original document is attached to the signed copy as it was signed.
- A signature's stamp always carries its label, the verification code and day, and the QR code: a smaller field's stamp grows about its center to 120 by 30 points. The certificate pages list every signer and every step of the audit trail, on as many pages as they need.
- A v5 copy whose evidence lacks what re-making its pages needs (the document, an entry or the audit trail) fails: a genuine copy always carries them.
- A v5 signed copy's pages must also be anchored as sealed (`attest.signed_copy.v1`): until that anchor is there, the result is "not verified yet".
- The verifier attached to a signed copy or a certificate must be one Attest published: every build Attest has served is anchored by its platform organization (`attest.verifier.v1`, TRUST.md), and the verifier checks the attached one against those anchors. A changed or unknown verifier fails; an earlier release is accepted and noted as updated since.
- The certificate PDF of a v5 agreement is made by the same renderer (variant `certificate`: no document, entries or audit trail) and its pages are re-made and compared byte for byte, like a signed copy's. The completion details name the audit trail by its SHA-256, so the certificate carries the details and the trail stays with the parties; a signed copy's trail must hash to that value. Earlier certificates say plainly that their own pages aren't checked.
- A link, an outline item or a chained action keeps only a jump within the document, an article thread, a web or email address, or a page turn: any other action is removed, whatever its type, including `javascript:`, `data:` and relative addresses and commands such as print. Every name, address and subtype is read through indirect references, as readers read them.
- Attachments are found the way a reader finds them, through file specifications, whatever their name or first bytes, and every file other than the evidence and the document must be a verifier build Attest anchored. Files the signed pages carry themselves are reported.
- `npm test` also renders fixtures to the exact bytes Attest's app makes, with no active content left: a document with every kind of active content, and twenty signers with tiny fields and sixty steps.

Before release, three independent reviews of this version found that a script chained after a link survived the renderer, that the attached verifier wasn't checked, that an attachment starting with a byte order mark, a comment or an SVG escaped that check, that `javascript:` links and print commands survived, that an action whose type was an indirect reference escaped the cleaning, and that a certificate's pages could be redrawn around genuine evidence. All are fixed above.

Affected versions: 1.0.0 to 1.4.2 don't check the verifier attached to a signed copy, so a copy whose attached verifier was replaced still verifies there. Check signed copies with 1.5.0, and open an attached verifier only after this page confirms it. Earlier formats otherwise verify as in 1.4.2.

## 1.4.2 (2026-10-12)

- Certificates and Proof Cards: an issuer's signature counts only against the key Attest committed on chain. The issuer's DID document in the evidence may carry only that key (as a Multikey and as a JWK, under the issuer's DID), and every proof, on the card and on its status lists, must name it. Found by an independent review: 1.0.0 to 1.4.1 checked a certificate's or card's signature against whichever key its DID document listed, so a fabricated certificate or card whose DID document added a key of the forger's own could verify.
- A certificate whose evidence lacks the issued PDF's fingerprint or the issuer's credential fails, instead of skipping its anchor.
- Keys resolve only from the issuer's DID document: no other DID (did:key included) can sign.

Affected versions: 1.0.0 to 1.4.1, for certificates and Proof Cards. Signed agreements, receipts, agreement proofs and Analytics are not affected. Use 1.4.2.

## 1.4.1 (2026-10-12)

- Proof Cards verify in Firefox: the issuer's key is a compressed P-256 point, which Firefox's WebCrypto refuses to import (raw or in SPKI). The verifier decompresses it, checking the point is on the curve, before importing it. 1.1.0 to 1.4.0 report a genuine card's issuer signature as invalid in Firefox; Chromium and WebKit were not affected.

## 1.4.0 (2026-10-12)

A pinned trust root, and nothing taken on trust from the file being checked. TRUST.md describes the model and every attack it stops.

- The chain (Horizen, 26514), Attest's registries, the registry authority, the passkey site (attest.datahubz.com) and the circuits' verification keys are pinned in the verifier. Evidence can no longer name its own node, contract, relying party or verification key. Any node can be entered; its chain id is checked.
- An anchor counts only when its wallet is one of Attest's: registered on AttestRegistryV3 by the registry authority, and not revoked before the anchor. The registries are open to any wallet.
- Agreements need Attest's own anchor, `attest.agreement.v1`, which commits to the signed state and to every signer's statement, passkey key and signature: a receipt that any account could record for a forged state no longer suffices, and a swapped passkey key fails. Agreements completed before this release are anchored the same way.
- Signers' statements must name the agreement, the signer, the title and the time the signed state lists; the signed state must list exactly the evidence's signers. Names, titles and dates shown are the signed ones.
- Signed copies are read strictly: after the signed pages there must be exactly Attest's update attaching the evidence, the original and the verifier. A later update, a redefined page, a script, an annotation or any other addition fails, and the verifier offers the signed pages exactly as sealed. Attachments are taken only from that update.
- Zero-knowledge proofs are checked against the pinned keys. Proof statements are built from the checked public inputs.
- Analytics days need Attest's `attest.analytics.v1` anchor; certificates take their title, issuer and validity from the signed content and credential, and each signer's statement and key from the issuer's credential; Proof Cards need the issuer's key committed by an Attest wallet.
- Receipts show their description as the recording account's own text: the anchor covers the receipt and its fingerprint.
- The page runs only its own scripts (a Content Security Policy by hash), links only to the pinned explorer, and accepts one record at a time.
- Reads AttestRegistryV3 (anchors from October 12, 2026) and AttestRegistryV2, and evidence formats agreement v4 and v2 of the others.
- Agreements completed in September 2026, signed before passkeys, show their signers without a passkey signature instead of failing: Attest's anchor commits to that.

Affected versions: 1.0.0 to 1.3.0 take the chain node, the registry contract, the passkey site and the verification keys from the file being checked, and accept anchors from any wallet and bytes appended after a signed copy's evidence. A fabricated record could verify with them. Use 1.4.0.

## 1.3.0 (2026-10-10)

- Attest Analytics evidence: a sealed day's anchored summary, figures and commitments; each figure recounted from the records it committed to and each Merkle root recomputed; each committed anchor transaction read from the chain; inclusion proofs for a party's own records. Method in ANALYTICS.md.

## 1.2.0 (2026-10-10)

- Signed copies (evidence v3) authenticate their visible pages: the verifier hashes the PDF's pages, which come before the evidence (a PDF incremental update), and checks that exact hash is anchored as the agreement's signed copy by the wallet that anchored its signed state. Pages that were changed, or rebuilt around the same attachments, fail.
- Copies in evidence v1 and v2 say plainly that their visible pages are not covered, and how to check them.
- "The original document inside is exactly the one signed" replaces "The document is exactly the one signed", which could be read as covering the visible pages.

Affected versions: 1.0.0 and 1.1.0 report a PDF whose visible pages were altered, with its attachments intact, as verified: they authenticate the attachments only. Use 1.2.0.

## 1.1.0 (2026-10-10)

Reads every Attest record: signed agreements (v1, v2), receipts, certificates, Proof Cards and agreement proofs (v1 each).

- Receipts and scan proofs: file fingerprint, Merkle path, anchor, Groth16 proof and its binding to the receipt.
- Certificates: content, signers' passkeys, issuer signature (vc+jwt), issuer key on chain, PDF, anchor from the issuer's wallet, revocation read from the chain, findings-closure proof.
- Proof Cards: holder's passkey approval, selective-disclosure signature (ecdsa-sd-2023), signed status lists and their anchors, issuance anchor, current status read from the chain.
- Agreement proofs: Groth16, revealed people and completion day, anchored root. Proofs inside signed agreements are now checked in the page too.
- Issuer keys, revocations, card status changes and the cards context are checked by values anyone can recompute (FORMAT.md).
- Built from source with a reproducible build; libraries are bundled from the lockfile.
- The node field overrides the node named by the evidence; it no longer pins the first one used.

## 1.0.0 (2026-10-10)

First release. Reads evidence formats v1 and v2.

- Format v2: document, entries, statements, WebAuthn signatures, signed state, Merkle path and on-chain anchor.
- Format v1: statements and WebAuthn signatures; reports what the format does not carry.
- Reports newer formats and points to the latest release.
- Opt-in check for a newer version.
