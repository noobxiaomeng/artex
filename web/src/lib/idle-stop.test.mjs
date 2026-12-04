import {
  IDLE_STOP_DEFAULT_ROUNDS,
  IDLE_STOP_DEFAULT_SECONDS,
  IDLE_STOP_MAX_ROUNDS,
  IDLE_STOP_MIN_MINUTES,
  idleStopMinutes,
  idleStopRounds,
  idleStopRoundsFromInput,
  idleStopSecondsFromMinutes,
} from "./idle-stop.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("服务端的轮数：缺失或不认识的回落默认 5；负数当 0（关）；超过 100 夹到 100", () => {
  assert.equal(IDLE_STOP_DEFAULT_ROUNDS, 5);
  assert.equal(idleStopRounds(3), 3);
  assert.equal(idleStopRounds("8"), 8);
  assert.equal(idleStopRounds(0), 0);
  assert.equal(idleStopRounds(undefined), 5);
  assert.equal(idleStopRounds(null), 5);
  assert.equal(idleStopRounds("abc"), 5);
  assert.equal(idleStopRounds(-2), 0);
  assert.equal(idleStopRounds(500), IDLE_STOP_MAX_ROUNDS);
});

test("服务端的秒数换成界面上的分钟：0 还是 0；缺失回落默认 3 小时；不是整分钟的看最接近的分钟", () => {
  assert.equal(IDLE_STOP_DEFAULT_SECONDS, 10800);
  assert.equal(idleStopMinutes(0), 0);
  assert.equal(idleStopMinutes(3600), 60);
  assert.equal(idleStopMinutes(7200), 120);
  assert.equal(idleStopMinutes(undefined), 180);
  assert.equal(idleStopMinutes(null), 180);
  assert.equal(idleStopMinutes("abc"), 180);
  assert.equal(idleStopMinutes(181), 3);
  assert.equal(idleStopMinutes(-5), 0);
});

test("界面上的分钟换成秒：0 = 关；正整数分钟乘 60；空、负数、不是数字、小于 5 分钟都判非法", () => {
  assert.equal(IDLE_STOP_MIN_MINUTES, 5);
  assert.equal(idleStopSecondsFromMinutes("0"), 0);
  assert.equal(idleStopSecondsFromMinutes(0), 0);
  assert.equal(idleStopSecondsFromMinutes("120"), 7200);
  assert.equal(idleStopSecondsFromMinutes(7), 420);
  for (const bad of ["", " ", "-1", "-60", "abc", "1.5", "4", null, undefined, NaN]) {
    assert.equal(idleStopSecondsFromMinutes(bad), null, `${String(bad)} 应判非法`);
  }
});

test("界面上的轮数：0 到 100 的整数；空、负数、小数、不是数字都判非法", () => {
  assert.equal(idleStopRoundsFromInput("0"), 0);
  assert.equal(idleStopRoundsFromInput(0), 0);
  assert.equal(idleStopRoundsFromInput("12"), 12);
  assert.equal(idleStopRoundsFromInput(100), 100);
  for (const bad of ["", "-1", "2.5", "abc", "101", null, undefined, NaN]) {
    assert.equal(idleStopRoundsFromInput(bad), null, `${String(bad)} 应判非法`);
  }
});
