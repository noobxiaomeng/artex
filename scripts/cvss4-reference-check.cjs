// Offline validation against the pinned FIRST JavaScript calculator.
// Run: node scripts/cvss4-reference-check.cjs extracted/cvss4-validation-2026-11-13
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const crypto = require("node:crypto");

const root = process.argv[2];
if (!root) throw new Error("usage: node cvss4-reference-check.cjs <validation-directory>");
for (const entry of JSON.parse(fs.readFileSync(path.join(root, "source-manifest.json"), "utf8"))) {
  const actual = crypto.createHash("sha256").update(fs.readFileSync(path.join(root, entry.file))).digest("hex");
  if (actual !== entry.sha256 || !entry.exact_upstream_bytes) throw new Error(`source hash mismatch: ${entry.file}`);
}
const context = vm.createContext({});
for (const file of ["cvss_lookup.js", "max_composed.js", "max_severity.js", "cvss_score.js"]) {
  vm.runInContext(fs.readFileSync(path.join(root, "official-calculator", file), "utf8"), context, { filename: file });
}
function lines(file) {
  const result = fs.readFileSync(path.join(root, file), "utf8").replace(/^\uFEFF/, "").split(/\r?\n/);
  if (result.at(-1) === "") result.pop();
  return result;
}
const vectors = lines("reference-vectors");
const scores = lines("reference-scores");
if (vectors.length !== scores.length) throw new Error("vector/score row counts differ");
const keys = "AV AC AT PR UI VC VI VA SC SI SA E CR IR AR MAV MAC MAT MPR MUI MVC MVI MVA MSC MSI MSA S AU R V RE U".split(" ");
let valid = 0;
let invalid = 0;
const discrepancies = [];
for (let i = 0; i < vectors.length; i++) {
  const row = scores[i];
  if (row === "Invalid vector string" || row.includes("'score': 'error'")) {
    invalid++;
    continue;
  }
  const expected = /'score': ([0-9.]+)/.exec(row);
  const referenceVector = /'vector': '([^']*)'/.exec(row);
  if (!expected || !referenceVector || referenceVector[1] !== vectors[i]) {
    throw new Error(`malformed or misaligned reference at line ${i + 1}`);
  }
  const metrics = Object.fromEntries(keys.map(key => [key, "X"]));
  for (const entry of vectors[i].split("/").slice(1)) {
    const [key, value] = entry.split(":");
    metrics[key] = value;
  }
  const macro = context.macroVector(metrics);
  const actual = context.cvss_score(metrics, context.cvssLookup_global, context.maxSeverity, macro);
  valid++;
  if (actual !== Number(expected[1])) {
    discrepancies.push({ line: i + 1, vector: vectors[i], actual, expected: Number(expected[1]) });
  }
}
console.log(JSON.stringify({ implementation: "FIRST JavaScript (pinned)", rows: vectors.length, valid, invalid, discrepancies }, null, 2));
if (discrepancies.length > 0 || valid === 0) process.exitCode = 1;
