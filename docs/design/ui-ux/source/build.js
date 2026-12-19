const pptxgen = require("pptxgenjs");
const path = require("path");
const fs = require("fs");
const { applyTheme } = require(process.env.PPTX_SKILL + "/scripts/apply_theme.js");

const OUT = process.argv[2];
const PNG = path.join(__dirname, "out/png");
const ICONS = path.join(__dirname, "out/icons");
const BRAND = path.join(__dirname, "../../../../assets/brand/generated/app-icon-512.png");

const THEME = {
  name: "Patina",
  headFontFace: "Arial",
  bodyFontFace: "Arial",
  colors: {
    dk1: "20262F", lt1: "EEF1F5", dk2: "2A313D", lt2: "A3ACBA",
    accent1: "C8512B", accent2: "4F74A8", accent3: "2E937F", accent4: "B98A26",
    accent5: "7461B5", accent6: "CF3A4C", hlink: "4F74A8", folHlink: "7461B5",
  },
};

const pres = new pptxgen();
pres.layout = "LAYOUT_WIDE"; // 13.333 x 7.5
pres.title = "Rusty ASN.1: UI and UX preview";
pres.author = "Rusty ASN.1";
pres.theme = { headFontFace: THEME.headFontFace, bodyFontFace: THEME.bodyFontFace };
const C = pres.SchemeColor;

// slide-level colours: dark slides throughout so the mockups carry the colour
const BG = C.text1;        // dk1 20262F
const INK = C.background1; // lt1 EEF1F5
const MUTED = C.background2; // lt2 A3ACBA
const CARD = C.text2;      // dk2 2A313D

pres.defineSlideMaster({
  title: "Title",
  background: { color: BG },
  objects: [
    { placeholder: { options: { name: "title", type: "title", x: 0.6, y: 2.35, w: 6.2, h: 1.1, fontSize: 48, bold: true, color: INK, valign: "middle", align: "left", margin: 0 }, text: "" } },
    { placeholder: { options: { name: "body", type: "body", x: 0.6, y: 3.5, w: 5.8, h: 1.2, fontSize: 18, color: MUTED, valign: "top", margin: 0 }, text: "" } },
  ],
});
pres.defineSlideMaster({
  title: "Mockup",
  background: { color: BG },
  objects: [
    { placeholder: { options: { name: "title", type: "title", x: 0.6, y: 0.35, w: 10.4, h: 0.75, fontSize: 32, bold: true, color: INK, valign: "middle", align: "left", margin: 0 }, text: "" } },
    { text: { text: "Rusty ASN.1  UI and UX preview", options: { x: 0.6, y: 7.1, w: 5, h: 0.3, fontSize: 9, color: MUTED, margin: 0 } } },
  ],
  slideNumber: { x: 12.33, y: 7.1, w: 0.4, h: 0.3, fontSize: 9, color: "A3ACBA", align: "right" },
});

const IMG_AR = 828 / 1280;
function img(slide, name, x, y, w, alt) {
  const h = w * IMG_AR;
  slide.addImage({ path: path.join(PNG, name + ".png"), x, y, w, h, altText: alt || name, objectName: name });
  return h;
}
function sheet(slide, name, x, y, w, h, alt) {
  slide.addImage({ path: path.join(PNG, name + ".png"), x, y, w, h, altText: alt, objectName: name });
}
function title(slide, t) { slide.addText(t, { placeholder: "title" }); }
function tag(slide, text, color, x = 11.0, y = 0.52) {
  const w = 0.12 * text.length + 0.35;
  slide.addText(text, { shape: pres.shapes.ROUNDED_RECTANGLE, rectRadius: 0.2, x: 13.333 - 0.6 - w, y, w, h: 0.4,
    fill: { color }, color: "FFFFFF", fontSize: 12, bold: true, align: "center", valign: "middle", margin: 0, isTextBox: true, objectName: "milestone-tag" });
}
// left notes column: [{h, t}]
function notes(slide, items, x = 0.6, y = 1.45, w = 3.05) {
  const runs = [];
  items.forEach((it, i) => {
    runs.push({ text: it.h, options: { bold: true, color: INK, fontSize: 15, breakLine: true } });
    runs.push({ text: it.t, options: { color: MUTED, fontSize: 13, breakLine: i < items.length - 1, paraSpaceAfter: 14 } });
  });
  slide.addText(runs, { x, y, w, h: 5.55, valign: "top", margin: 0, isTextBox: true, objectName: "notes", lineSpacingMultiple: 1.05 });
}
function caption(slide, x, y, w, h, t) {
  // h: heading text, t: body text
  slide.addText([{ text: h, options: { bold: true, color: INK, fontSize: 15, breakLine: true } },
                 { text: t, options: { color: MUTED, fontSize: 12.5 } }],
    { x, y, w, h: 1.05, valign: "top", margin: 0, isTextBox: true, objectName: "caption" });
}
function two(slide, a, b, ca, cb) {
  const w = 5.95, y = 1.75;
  const h = img(slide, a, 0.6, y, w);
  img(slide, b, 0.6 + w + 0.23, y, w);
  caption(slide, 0.6, y + h + 0.18, w, ...ca);
  caption(slide, 0.6 + w + 0.23, y + h + 0.18, w, ...cb);
}
function add(section, master) { return pres.addSlide({ masterName: master || "Mockup", sectionTitle: section }); }

const S_INTRO = "Introduction", S_LANG = "Design language", S_M1 = "Milestone 1: ASN.1 workbench",
      S_NEXT = "Milestones 2 and 3", S_END = "Principles and open questions";

// 1 Title
pres.addSection({ title: S_INTRO });
let s = add(S_INTRO, "Title");
s.addImage({ path: BRAND, x: 0.6, y: 0.85, w: 1.35, h: 1.35, altText: "Rusty ASN.1 app icon", objectName: "app-icon" });
s.addText("Rusty ASN.1", { placeholder: "title" });
s.addText("How the desktop app looks and feels: one tool to view, edit and convert ASN.1 data, then manage and validate certificates.", { placeholder: "body" });
s.addText("UI and UX preview, 19 December 2026. Mockups drawn from the approved design spec and the Milestone 1 plan.", { x: 0.6, y: 6.55, w: 6.0, h: 0.5, fontSize: 11, color: MUTED, margin: 0, isTextBox: true });
s.addImage({ path: path.join(PNG, "workbench_dark.png"), x: 6.75, y: 1.55, w: 6.2, h: 6.2 * IMG_AR, altText: "Workbench in dark theme", objectName: "hero" });

// 2 Palette
pres.addSection({ title: S_LANG });
s = add(S_LANG);
title(s, "Patina: the colour system");
sheet(s, "design_palette", 0.6, 1.4, 12.13, 12.13 * 520 / 1600, "Patina palette swatches with names, hex values and roles");
s.addText([{ text: "Rust, steel and verdigris are the tag, length and value of every element. ", options: { bold: true, color: INK } },
           { text: "They tint the bytes in the hex view and make up the app icon. The other seven colours code node types and validation states; UI surfaces stay neutral greys so data colours stand out.", options: { color: MUTED } }],
  { x: 0.6, y: 5.6, w: 12.1, h: 0.9, fontSize: 15, margin: 0, valign: "top", isTextBox: true });

// 3 Typography
s = add(S_LANG);
title(s, "Two typefaces: Inter for UI, JetBrains Mono for data");
sheet(s, "design_type", 0.6, 1.45, 8.0, 8.0 * 560 / 1600, "Type specimen");
const scale = [["Screen titles", "Inter SemiBold 18–24"], ["Tabs, nav, buttons", "Inter 13–13.5"], ["Tree rows, values", "Inter 13"],
               ["Labels, captions", "Inter 11.5–12.5"], ["Hex, dumps, paths", "JetBrains Mono 11–12"]];
const rows = [];
scale.forEach(([a, b], i) => {
  rows.push({ text: a, options: { bold: true, color: INK, fontSize: 14, breakLine: true } });
  rows.push({ text: b, options: { color: MUTED, fontSize: 13, breakLine: i < scale.length - 1, paraSpaceAfter: 12 } });
});
s.addText(rows, { x: 9.0, y: 1.45, w: 3.7, h: 4.2, margin: 0, valign: "top", isTextBox: true, objectName: "type-scale" });
s.addText("Sizes in points at 100% zoom. Hex tints sit behind the digits at 25% alpha in light mode and 35% in dark mode, so the digits stay readable.",
  { x: 0.6, y: 4.5, w: 8.0, h: 0.8, fontSize: 13, color: MUTED, margin: 0, valign: "top", isTextBox: true });
s.addText("Sentence case everywhere. Errors say what happened and what to do.", { x: 0.6, y: 5.4, w: 8.0, h: 0.5, fontSize: 15, bold: true, color: INK, margin: 0, isTextBox: true });

// 4 Iconography
s = add(S_LANG);
title(s, "Iconography: 116 drawn icons in four sets");
sheet(s, "iconography", 1.47, 1.3, 10.4, 10.4 * 860 / 1600, "Icon sets: UI, entity, node chips, status badges");

// 5 Anatomy
pres.addSection({ title: S_M1 });
s = add(S_M1);
title(s, "Anatomy of the window");
img(s, "anatomy_light", 0.6, 1.35, 8.9, "Annotated workbench");
const parts = [["Sidebar", "Logo, nav, theme switch. 200 pt."], ["Document tabs", "One per file; ● when unsaved."],
  ["Document toolbar", "View switch, search, view options, schema, undo, save."],
  ["Tree", "Chip, type, field label, value, offset, length."], ["Hex view", "16 bytes a row; selection tinted tag, length, value."],
  ["Details", "Element header and a typed value editor."], ["Status bar", "Path, offset, lengths, depth, size."],
  ["Command palette", "Every action, ⌘K."]];
parts.forEach(([h, t], i) => {
  const y = 1.4 + i * 0.7;
  s.addText(String(i + 1), { shape: pres.shapes.OVAL, x: 9.8, y, w: 0.36, h: 0.36, fill: { color: C.accent1 }, color: "FFFFFF", fontSize: 12, bold: true, align: "center", valign: "middle", margin: 0, isTextBox: true });
  s.addText([{ text: h, options: { bold: true, color: INK, fontSize: 13.5, breakLine: true } }, { text: t, options: { color: MUTED, fontSize: 11 } }],
    { x: 10.3, y: y - 0.04, w: 2.45, h: 0.68, margin: 0, valign: "top", isTextBox: true });
});

// 6 Empty workbench
s = add(S_M1);
title(s, "First launch: an empty workbench that invites action");
notes(s, [{ h: "One clear start", t: "Title “Open ASN.1 data” with the three ways in: Open file…, Paste text, Samples." },
          { h: "Drop anywhere", t: "The dashed frame says the whole area takes a dropped file." },
          { h: "Recent files", t: "Up to 10, newest first, below the buttons." },
          { h: "Restores your session", t: "Tabs, including unsaved ones, come back after a restart or crash." }]);
img(s, "empty_light", 3.95, 1.35, 8.78, "Empty workbench");

// 7 Workbench light
s = add(S_M1);
title(s, "A certificate open in the workbench");
notes(s, [{ h: "Tree with field names", t: "X509.cer matches the Certificate schema, so rows read tbsCertificate, validity, notBefore." },
          { h: "Hex in sync", t: "Selecting notBefore tints its tag 17, length 0D and 13 value bytes. Clicking a byte selects its element." },
          { h: "Typed editor", t: "A UTC date and time editor for UTCTime, with Apply and Revert." },
          { h: "Real data", t: "Every value, offset and byte here is decoded from assets/samples/X509.cer." }]);
img(s, "workbench_light", 3.95, 1.35, 8.78, "Workbench with X509.cer");

// 8 Dark
s = add(S_M1);
title(s, "The same screen in the dark theme");
img(s, "workbench_dark", 1.75, 1.3, 9.0, "Workbench in dark theme");
s.addText("Follows the OS by default; the sidebar switch or Settings overrides it. Surfaces are iron; TLV tints rise to 35% alpha.",
  { x: 10.95, y: 1.35, w: 1.8, h: 3.5, fontSize: 13, color: MUTED, margin: 0, valign: "top", isTextBox: true });

// 9 Editing
s = add(S_M1);
title(s, "Editing: right-click, type, apply, undo");
notes(s, [{ h: "Context menu", t: "Copy, cut, paste before/after/as child, add, delete, parse as ASN.1, save element, hashes." },
          { h: "Value editor", t: "INTEGER takes decimal or 0x hex and shows the encoding before you apply." },
          { h: "Lengths follow", t: "Only the edited element and its ancestors' length headers are re-encoded." },
          { h: "Safe to explore", t: "The tab shows ● until saved; ⌘Z and ⇧⌘Z undo and redo every edit." }]);
img(s, "editing_light", 3.95, 1.35, 8.78, "Editing an INTEGER with the context menu open");

// 10 Input text
s = add(S_M1);
title(s, "Input text: paste PEM, Base64 or hex and watch it parse");
notes(s, [{ h: "Live re-parse", t: "The structure updates 300 ms after you stop typing." },
          { h: "Keeps the last good parse", t: "A typo shows in crimson under the editor with the line; the tree and hex keep the last valid result." },
          { h: "Messy input welcome", t: "Windows line endings, several PEM blocks, bare Base64, hex with colons or 0x." }]);
img(s, "input_light", 3.95, 1.35, 8.78, "Input text view with a Base64 error");

// 11-13 Tools
s = add(S_M1);
title(s, "Tools: text dump and converter");
two(s, "tool_dump_light", "tool_converter_light",
  ["Text dump", "OpenSSL asn1parse or certutil style for the active tab, with Copy and Save as…"],
  ["Converter", "Hex, Base64, PEM (with label), text or binary, converted live. Open in workbench makes a new tab."]);
s = add(S_M1);
title(s, "Tools: compare and hashes");
two(s, "tool_compare_light", "tool_hashes_light",
  ["Compare", "Side-by-side trees. Changed in brass, only left in crimson, only right in verdigris; “4 differences” with next and previous."],
  ["Hashes", "MD5 to SHA-512 of the selected element, whole and value only, each with a copy button."]);
s = add(S_M1);
title(s, "Tools: OID dictionary and modules");
two(s, "tool_oids_light", "tool_modules_light",
  ["OID dictionary", "Search 2,769 built-in names; add your own inline. Yours override built-in names and save at once."],
  ["Modules", "Browse the 16 bundled ASN.1 modules down to fields, then label the selected element as any type."]);

// 14 Palette, settings, about
s = add(S_M1);
title(s, "Command palette, settings and About");
const wbig = 7.3;
const hbig = img(s, "palette_light", 0.6, 1.4, wbig, "Command palette over the workbench");
caption(s, 0.6, 1.4 + hbig + 0.15, wbig, "Command palette  ⌘K", "Every command, ranked: prefix matches first, then word starts. Right: Settings (theme, tree-view toggles, applied at once) and About (version, licences).");
const wsm = 4.1;
const hsm = img(s, "settings_light", 8.63, 1.4, wsm, "Settings");
img(s, "about_light", 8.63, 1.4 + hsm + 0.2, wsm, "About");

// 15 Resilience
s = add(S_M1);
title(s, "Broken input opens as far as it parses");
two(s, "malformed_light", "garbage_light",
  ["Damaged file", "A bad length becomes one malformed element with the reason; everything else is still shown, selectable and editable."],
  ["Not ASN.1 at all", "The tab opens in Input text with a banner saying what failed and what to try. Files over 16 MiB are refused with a toast."]);

// 16 M2
pres.addSection({ title: S_NEXT });
s = add(S_NEXT);
title(s, "Certificates, chains and validation");
tag(s, "Milestone 2  preview", C.accent4);
two(s, "m2_certificate_light", "m2_validate_light",
  ["Certificate view", "Chain tree on the left; summary card with validity bar and fingerprints, then extensions. Opens in the workbench in one click."],
  ["Validate", "Pick a purpose, hostname, date and trust anchors. The chain shows as cards with status badges; every check explains itself."]);

// 17 M3
s = add(S_NEXT);
title(s, "Workspace: keys, certificates and more");
tag(s, "Milestone 3  preview", C.accent5);
two(s, "m3_keys_light", "m3_new_cert_light",
  ["Workspace lists", "A folder of PEM files. Table on the left, details on the right, with what uses each key."],
  ["New certificate", "A side panel, not a dialog stack: template, key, subject, validity and issuer, then extensions and signing."]);

// 18 Principles
pres.addSection({ title: S_END });
s = add(S_END);
title(s, "Interaction principles");
const pr = [["command", "Keyboard first", "Every action is in the palette (⌘K); frequent ones have shortcuts; arrows move through the tree."],
  ["hex-view", "Byte-exact round trip", "Opening and saving unchanged data gives back the same bytes. The hex view shows the real encoding."],
  ["warning", "Never crash on bad input", "Garbage, truncation and oversized files end in a clear message, never a panic."],
  ["info", "Explain, don't just flag", "Errors name the problem and the fix. Validation says why, in plain words."],
  ["nav-validate", "Fail closed", "An unknown critical extension or unsupported algorithm is a failure, never a pass."],
  ["fetch-online", "No surprise network", "CRL, OCSP and AIA fetches happen only when you click."]];
pr.forEach(([ic, h, t], i) => {
  const col = i % 3, row = Math.floor(i / 3);
  const x = 0.6 + col * 4.1, y = 1.5 + row * 2.75;
  s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x, y, w: 3.85, h: 2.5, rectRadius: 0.12, fill: { color: CARD }, line: { type: "none" }, objectName: "card-" + i });
  s.addShape(pres.shapes.OVAL, { x: x + 0.3, y: y + 0.3, w: 0.62, h: 0.62, fill: { color: C.accent1 }, line: { type: "none" } });
  s.addImage({ path: path.join(ICONS, ic + ".png"), x: x + 0.43, y: y + 0.43, w: 0.36, h: 0.36, altText: h + " icon" });
  s.addText(h, { x: x + 0.3, y: y + 1.07, w: 3.3, h: 0.4, fontSize: 17, bold: true, color: INK, margin: 0, isTextBox: true });
  s.addText(t, { x: x + 0.3, y: y + 1.5, w: 3.3, h: 0.9, fontSize: 13, color: MUTED, margin: 0, valign: "top", isTextBox: true });
});

// 19 Open questions
s = add(S_END);
title(s, "Guesses in these mockups for you to confirm");
const qs = [
  ["Tree columns", "Offset and length as right-aligned columns with a header row; field labels in grey after the type."],
  ["Status bar", "Element path on the left as well as the plan's offset · header · content · depth text on the right."],
  ["Hex panel", "A small header with a Tag / Length / Value legend; tree left, hex top right, details bottom right."],
  ["Primary buttons", "Filled rust (white on rust is 4.5:1, just AA); selection and focus in steel."],
  ["Empty state", "A Recent list under the three buttons; Commands ⌘K button at the right of the tab bar."],
  ["Damaged files", "A brass banner above the tree saying how many elements failed to decode."],
  ["Milestone 2", "Certificates and Validate in the sidebar, listing certificates from open files before workspaces exist."],
  ["Milestone 3", "A workspace switcher under the logo; New certificate as a 3-step side panel. Sample names are fictional."]];
const half = Math.ceil(qs.length / 2);
[qs.slice(0, half), qs.slice(half)].forEach((grp, ci) => {
  const runs = [];
  grp.forEach(([h, t], i) => {
    runs.push({ text: h, options: { bold: true, color: INK, fontSize: 15, breakLine: true } });
    runs.push({ text: t, options: { color: MUTED, fontSize: 13, breakLine: i < grp.length - 1, paraSpaceAfter: 16 } });
  });
  s.addText(runs, { x: 0.6 + ci * 6.2, y: 1.5, w: 5.8, h: 5.4, margin: 0, valign: "top", isTextBox: true, objectName: "questions-" + ci });
});

(async () => {
  await pres.writeFile({ fileName: OUT });
  await applyTheme(OUT, THEME);
  console.log("wrote", OUT);
})();
