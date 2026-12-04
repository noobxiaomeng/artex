import { EVIDENCE_VERIFY_MODES, evidenceVerifyLabel, evidenceVerifyMode } from "./evidence-verify.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("服务端的值归到三个档位；缺失或不认识的回落 warn", () => {
  assert.equal(evidenceVerifyMode("off"), "off");
  assert.equal(evidenceVerifyMode("warn"), "warn");
  assert.equal(evidenceVerifyMode("block"), "block");
  assert.equal(evidenceVerifyMode(undefined), "warn");
  assert.equal(evidenceVerifyMode(null), "warn");
  assert.equal(evidenceVerifyMode(""), "warn");
  assert.equal(evidenceVerifyMode("strict"), "warn");
});

test("下拉里每个档位都有对应的字，三档各不相同，默认档标出来", () => {
  assert.deepEqual(EVIDENCE_VERIFY_MODES, ["off", "warn", "block"]);
  const labels = EVIDENCE_VERIFY_MODES.map(evidenceVerifyLabel);
  assert.equal(new Set(labels).size, 3);
  assert.ok(labels.every((label) => label.length > 0));
  assert.match(labels[EVIDENCE_VERIFY_MODES.indexOf("warn")], /默认/);
});
