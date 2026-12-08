"use strict";
/* FR-08: запуск окна. app.js загружается в песочницу без document (автозапуск не срабатывает), затем boot()
   прогоняется на поддельном окне с ручными часами: мост сразу, с задержкой, только опросом, никогда, демо. */
const fs = require("fs");
const path = require("path");
const vm = require("vm");
const assert = require("assert");

const ui = (name) => fs.readFileSync(path.join(__dirname, "..", "aiav", "window", "ui", name), "utf8");
const ctx = vm.createContext({ console });
vm.runInContext(ui("i18n.js"), ctx);  // как в index.html: словарь до app.js
vm.runInContext(ui("app.js"), ctx);
const boot = ctx.boot;
assert.strictEqual(typeof boot, "function", "в app.js нет boot()");

function fakeWindow(search) {
  const w = { location: { search: search || "", reloaded: 0, reload() { this.reloaded++; } }, now: 0, timers: [], listeners: {} };
  w.addEventListener = (ev, fn) => { (w.listeners[ev] = w.listeners[ev] || []).push(fn); };
  w.fire = (ev) => (w.listeners[ev] || []).forEach((fn) => fn());
  w.setTimeout = (fn, ms) => { w.timers.push({ fn, at: w.now + ms, every: 0 }); return w.timers.length - 1; };
  w.setInterval = (fn, ms) => { w.timers.push({ fn, at: w.now + ms, every: ms }); return w.timers.length - 1; };
  w.clearInterval = (id) => { w.timers[id] = null; };
  w.advance = (ms) => {
    const end = w.now + ms;
    for (;;) {
      const next = w.timers.map((t, i) => [t, i]).filter(([t]) => t && t.at <= end).sort((a, b) => a[0].at - b[0].at)[0];
      if (!next) break;
      const [t, i] = next;
      w.now = t.at;
      if (t.every) t.at += t.every; else w.timers[i] = null;
      t.fn();
    }
    w.now = end;
  };
  return w;
}

function fakeUi() {
  const ui = { started: [], waits: [], demoLoads: 0, retry: null };
  ui.start = (bridge, backend) => ui.started.push([bridge, backend]);
  ui.waiting = (kind) => ui.waits.push(kind);
  ui.loadDemo = (done) => { ui.demoLoads++; done(); };
  ui.onRetry = (fn) => { ui.retry = fn; };
  return ui;
}

const core = { overview() {} };
const demo = { overview() {}, demo: true };
const results = [];
function check(name, fn) { fn(); results.push(name); }

check("мост сразу", () => {
  const w = fakeWindow(); w.pywebview = { api: core }; w.mockApi = demo;
  const ui = fakeUi(); boot(w, ui);
  assert.deepStrictEqual(ui.started, [[core, "core"]]);
  assert.deepStrictEqual(ui.waits, []);
});

check("мост с задержкой: ожидание, затем рабочий API, демо не включается", () => {
  const w = fakeWindow(); w.mockApi = demo;
  const ui = fakeUi(); boot(w, ui);
  assert.deepStrictEqual(ui.waits, ["connecting"]);
  w.advance(6000);
  assert.deepStrictEqual(ui.waits, ["connecting", "no-core"]);
  assert.deepStrictEqual(ui.started, []);
  w.pywebview = { api: core }; w.fire("pywebviewready");
  assert.deepStrictEqual(ui.started, [[core, "core"]]);
  w.advance(10000); w.fire("pywebviewready");
  assert.strictEqual(ui.started.length, 1, "второй запуск");
});

check("мост появился без события: подхватывается опросом", () => {
  const w = fakeWindow(); w.pywebview = {};
  const ui = fakeUi(); boot(w, ui);
  w.advance(1000);
  assert.deepStrictEqual(ui.started, []);
  w.pywebview.api = core;
  w.advance(300);
  assert.deepStrictEqual(ui.started, [[core, "core"]]);
  w.advance(10000);
  assert.deepStrictEqual(ui.waits, ["connecting"], "после подключения ожидание не показывается");
});

check("мост не приходит никогда: действий нет, повтор перезагружает", () => {
  const w = fakeWindow(); w.pywebview = {}; w.mockApi = demo;
  const ui = fakeUi(); boot(w, ui);
  w.advance(600000);
  assert.deepStrictEqual(ui.started, []);
  assert.deepStrictEqual(ui.waits, ["connecting", "slow"]);
  ui.retry();
  assert.strictEqual(w.location.reloaded, 1);
});

check("демо только по явному адресу и только вне программы", () => {
  const w = fakeWindow("?demo"); w.mockApi = demo;
  const ui = fakeUi(); boot(w, ui);
  assert.deepStrictEqual(ui.started, [[demo, "demo"]]);
  const w2 = fakeWindow("?demo"); w2.pywebview = {}; w2.mockApi = demo;
  const ui2 = fakeUi(); boot(w2, ui2);
  assert.strictEqual(ui2.demoLoads, 0, "внутри программы демо не загружается");
  w2.advance(600000);
  assert.deepStrictEqual(ui2.started, []);
  const w3 = fakeWindow("?demonstration"); w3.mockApi = demo;
  const ui3 = fakeUi(); boot(w3, ui3);
  assert.strictEqual(ui3.demoLoads, 0);
});

check("в рабочей странице нет заглушки", () => {
  const html = fs.readFileSync(path.join(__dirname, "..", "aiav", "window", "ui", "index.html"), "utf8");
  assert.ok(!/mock\.js/.test(html), "index.html подключает mock.js");
  assert.ok(/id="app"[^>]*\binert\b/.test(html), "окно не закрыто до подключения");
});

check("A11: forget() не удаляет последний элемент, если искомого в списке нет", () => {
  assert.strictEqual(typeof ctx.forget, "function", "в app.js нет forget()");
  const a = { n: 1 }, b = { n: 2 }, ghost = { n: 3 };
  const store = [a, b];
  ctx.forget(store, ghost);
  assert.deepStrictEqual(store, [a, b], "отсутствующий элемент удалил другой");
  ctx.forget(store, a);
  assert.deepStrictEqual(store, [b]);
  ctx.forget(null, a);
});

console.log("ui_boot: " + results.length + " из 7");
