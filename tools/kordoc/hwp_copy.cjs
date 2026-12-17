/* Local HWP 5 container IO. The PC's Python host owns the masking policy. */
"use strict";

const fs = require("node:fs");
const CFB = require(require.resolve("cfb", { paths: [require.resolve("kordoc")] }));
const magic = Buffer.from("d0cf11e0a1b11ae1", "hex");
const marker = "\u0001Sh33tJ5";
const max = 8 * 1024 * 1024;

function validName(name) {
  return /^(?:FileHeader|DocInfo|PrvText|PrvImage|\u0005HwpSummaryInformation|RhwpLineSegTags|BodyText\/Section\d{1,3}|BinData\/BIN[\da-f]{4,8}\.(?:png|jpe?g|bmp|gif|tiff?))$/i.test(name);
}

function read(raw) {
  if (!raw.subarray(0, 8).equals(magic)) throw new Error("Unsupported container");
  const parsed = CFB.read(raw, {type: "buffer"});
  const root = parsed.FullPaths[0];
  const entries = [];
  const seen = new Set();
  for (const [i, item] of parsed.FileIndex.entries()) {
    const path = parsed.FullPaths[i];
    if (item.type === 0 || (i === 0 && item.type === 5)) continue;
    if (!path.startsWith(root)) throw new Error("Storage outside root");
    const name = path.slice(root.length);
    if (item.type === 1 && ["BodyText/", "BinData/"].includes(name)) continue;
    if (item.type === 2 && name === marker && Buffer.from(item.content || []).equals(Buffer.from("37323632", "hex"))) continue;
    if (item.type !== 2 || !validName(name) || seen.has(name.toLowerCase()) ||
        !Buffer.isBuffer(item.content) || item.content.length !== item.size) throw new Error("Unsupported stream");
    seen.add(name.toLowerCase());
    entries.push([name, item.content.toString("base64")]);
  }
  if (entries.length > 270) throw new Error("Too many streams");
  return Buffer.from(JSON.stringify(entries), "utf8");
}

function write(raw) {
  const document = CFB.utils.cfb_new({root: "Root Entry"});
  const seen = new Set();
  for (const [name, base64] of JSON.parse(raw.toString("utf8"))) {
    if (!validName(name) || seen.has(name.toLowerCase())) throw new Error("Unsupported stream");
    seen.add(name.toLowerCase());
    CFB.utils.cfb_add(document, name, Buffer.from(base64, "base64"), {unsafe: true});
  }
  return CFB.write(document, {type: "buffer"});
}

try {
  const raw = fs.readFileSync(0);
  if (raw.length > max) throw new Error("Container exceeds limit");
  const result = process.argv[2] === "read" ? read(raw) :
    process.argv[2] === "write" ? write(raw) : null;
  if (!result || result.length > max) throw new Error("Invalid result");
  process.stdout.write(result);
} catch {
  process.exitCode = 2;
}
