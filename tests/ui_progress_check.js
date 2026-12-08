"use strict";
/* Полоса хода загрузки полной базы хэшей на странице «Базы». app.js загружается в песочницу с поддельными
   элементами и ручным таймером: проверяются текст, состояние полосы и опрос моста до конца загрузки. */
const fs = require("fs");
const path = require("path");
const vm = require("vm");
const assert = require("assert");

const ui = (name) => fs.readFileSync(path.join(__dirname, "..", "aiav", "window", "ui", name), "utf8");
const els = {};
function el(id) {
  if (!els[id]) {
    const attrs = {};
    els[id] = { id, hidden: false, textContent: "", className: "", attrs,
      removeAttribute(k) { delete attrs[k]; },
      set value(v) { attrs.value = v; }, get value() { return attrs.value; } };
  }
  return els[id];
}
const timers = [];
const ctx = vm.createContext({ console, document: undefined,
  setInterval: (fn) => { timers.push(fn); return timers.length; },
  clearInterval: (id) => { if (id) timers[id - 1] = null; } });
vm.runInContext(ui("i18n.js"), ctx);  // как в index.html: словарь до app.js
vm.runInContext(ui("app.js"), ctx);  // без document автозапуск страницы не срабатывает
ctx.document = { getElementById: el };
const MB = 1048576;
const results = [];
async function check(name, fn) { await fn(); results.push(name); }
const settle = () => new Promise((r) => setImmediate(r));

(async () => {
  await check("текст хода: доля, без размера, стадии", () => {
    const t = ctx.basesProgressText;
    assert.strictEqual(typeof t, "function", "в app.js нет basesProgressText()");
    assert.strictEqual(t({ stage: "full", done: 312 * MB, total: 870 * MB }), "Скачано 312 из 870 МБ — 35 %");
    assert.strictEqual(t({ stage: "full", done: 900 * MB, total: 870 * MB }), "Скачано 900 из 870 МБ — 100 %");
    assert.strictEqual(t({ stage: "full", done: 12 * MB, total: 0 }), "Скачано 12 МБ");
    assert.ok(t({ stage: "full", done: 0, total: 0 }).startsWith("Соединяюсь"));
    assert.ok(t({ stage: "unpack", done: 0, total: 0 }).startsWith("Распаковываю"));
    assert.ok(t({ stage: "index", done: 0, total: 0 }).startsWith("Собираю"));
  });

  await check("полоса: видна только при стадии, доля — числом, иначе бегущая", () => {
    ctx.showBasesProgress({ stage: "full", done: 435 * MB, total: 870 * MB });
    assert.strictEqual(el("bs-progress").hidden, false);
    assert.strictEqual(el("bs-bar").value, 50);
    assert.ok(el("bs-progress-text").textContent.includes("50 %"));
    ctx.showBasesProgress({ stage: "unpack", done: 0, total: 0 });
    assert.strictEqual(el("bs-bar").value, undefined, "на распаковке полоса должна стать бегущей");
    ctx.showBasesProgress({ stage: "", done: 0, total: 0 });
    assert.strictEqual(el("bs-progress").hidden, true);
    ctx.showBasesProgress(null);
    assert.strictEqual(el("bs-progress").hidden, true);
  });

  await check("опрос: показывает ход, по окончании прячет полосу и зовёт продолжение один раз", async () => {
    const answers = [{ stage: "full", done: 0, total: 0, updating: true }, { stage: "full", done: 87 * MB, total: 870 * MB, updating: true },
      { stage: "", done: 0, total: 0, updating: false }];
    let asked = 0, done = 0;
    ctx.__fake = { bases_progress: async () => answers[Math.min(asked++, answers.length - 1)] };
    vm.runInContext("api = __fake;", ctx);
    ctx.startBasesPoll(() => { done++; });
    await settle();
    assert.strictEqual(el("bs-progress").hidden, false);
    assert.ok(el("bs-progress-text").textContent.startsWith("Соединяюсь"));
    const tick = timers.find(Boolean);
    assert.ok(tick, "опрос не поставил таймер");
    tick(); await settle();
    assert.strictEqual(el("bs-bar").value, 10);
    tick(); await settle();
    assert.strictEqual(done, 1);
    assert.strictEqual(el("bs-progress").hidden, true);
    assert.strictEqual(timers.filter(Boolean).length, 0, "таймер опроса не снят");
  });

  await check("опрос: сбой моста не роняет страницу и не прячет полосу", async () => {
    ctx.__fake = { bases_progress: async () => { throw new Error("мост занят"); } };
    vm.runInContext("api = __fake;", ctx);
    ctx.showBasesProgress({ stage: "full", done: 1, total: 2 });
    ctx.startBasesPoll();
    await settle();
    assert.strictEqual(el("bs-progress").hidden, false);
    ctx.stopBasesPoll();
    assert.strictEqual(el("bs-progress").hidden, true);
    assert.strictEqual(timers.filter(Boolean).length, 0);
  });

  console.log("ui_progress: " + results.length + " из 4");
})().catch((e) => { console.error(e && e.stack || e); process.exit(1); });
