"use strict";
/* Язык страницы: движок (t, tn, plural, wire, applyStatic) и загрузка страницы на обоих языках.
   i18n.js и app.js грузятся в песочницу, как в index.html (словарь первым); document заменён заготовкой,
   собранной из настоящего index.html: те же id и те же data-i18n*. Запускает tests/test_i18n.py. */
const fs = require("fs");
const path = require("path");
const vm = require("vm");
const assert = require("assert");

const UI = path.join(__dirname, "..", "aiav", "window", "ui");
const read = (name) => fs.readFileSync(path.join(UI, name), "utf8");
const html = read("index.html");

/* ---------- заготовка DOM ---------- */
class FakeEl {
  constructor(tag, attrs) {
    this.tag = tag; this.attrs = Object.assign({}, attrs); this.kids = []; this.own = ""; this.listeners = {};
    this.hidden = "hidden" in this.attrs; this.disabled = false; this.checked = false; this.value = "";
    this.className = this.attrs.class || ""; this.dataset = {}; this.style = {}; this.scrollTop = 0; this.inert = false;
    this.id = this.attrs.id || "";
  }
  get textContent() { return this.own + this.kids.map((k) => k.textContent).join(""); }
  set textContent(v) { this.own = String(v); this.kids = []; }
  get children() { return this.kids; }
  get firstElementChild() { return this.kids[0] || null; }
  append(...items) { for (const i of items.flat()) { if (typeof i === "string") this.own += i; else this.kids.push(i); } }
  replaceChildren(...items) { this.own = ""; this.kids = []; this.append(...items); }
  addEventListener(ev, fn) { (this.listeners[ev] = this.listeners[ev] || []).push(fn); }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }
  removeAttribute(k) { delete this.attrs[k]; }
  querySelectorAll() { return []; }
  closest() { return this; }
  remove() {}
  focus() {}
  showModal() { this.open = true; }
  close() { this.open = false; }
}

function parseAttrs(src) {
  const out = {};
  for (const m of src.matchAll(/([\w-]+)(?:="([^"]*)")?/g)) out[m[1]] = m[2] === undefined ? "" : m[2];
  return out;
}
const byId = {}, all = [];
for (const m of html.matchAll(/<(\w+)((?:\s[^<>]*?)?)\s*\/?>([^<]*)/g)) {
  const attrs = parseAttrs(m[2]);
  if (!attrs.id && !Object.keys(attrs).some((k) => k.startsWith("data-"))) continue;
  const el = new FakeEl(m[1], attrs);
  el.own = m[3].trim();  // запасной русский текст разметки
  all.push(el);
  if (attrs.id) byId[attrs.id] = el;
}
const documentElement = { dataset: { theme: "dark" }, lang: "ru" };
const fakeDocument = {
  documentElement,
  body: new FakeEl("body", {}),
  getElementById(id) { if (!byId[id]) throw new Error("в index.html нет элемента с id=" + id); return byId[id]; },
  createElement(tag) { return new FakeEl(tag, {}); },
  querySelectorAll(sel) {
    const m = /^\[([\w-]+)\]$/.exec(sel);
    return m ? all.filter((e) => m[1] in e.attrs) : [];
  },
};

function makeContext(extra) {
  const ctx = vm.createContext(Object.assign({ console, setTimeout: () => 0, clearTimeout() {}, setInterval: () => 0, clearInterval() {},
    requestAnimationFrame: (fn) => fn(), window: { addEventListener() {} }, location: { hash: "", search: "" } }, extra));
  vm.runInContext(read("i18n.js"), ctx);  // как в index.html: словарь до app.js
  vm.runInContext(read("app.js"), ctx);   // без document автозапуск страницы не срабатывает
  ctx.document = fakeDocument;
  return ctx;
}
const run = (ctx, code) => vm.runInContext(code, ctx);
const settle = async () => { for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r)); };

const results = [];
async function check(name, fn) { await fn(); results.push(name); }

(async () => {
  const ctx = makeContext();

  await check("plural: русский — три формы", () => {
    run(ctx, 'setLang("ru")');
    const p = (n) => run(ctx, `plural(${n}, ["a", "b", "c"])`);
    const cases = { 0: "c", 1: "a", 2: "b", 4: "b", 5: "c", 11: "c", 12: "c", 14: "c", 21: "a", 22: "b", 25: "c", 101: "a", 111: "c", 112: "c", 1000: "c" };
    for (const [n, want] of Object.entries(cases)) assert.strictEqual(p(n), want, "ru " + n);
  });

  await check("plural: английский — две формы", () => {
    run(ctx, 'setLang("en")');
    const p = (n) => run(ctx, `plural(${n}, ["one", "many"])`);
    for (const [n, want] of Object.entries({ 0: "many", 1: "one", 2: "many", 11: "many", 21: "many", 101: "many" })) assert.strictEqual(p(n), want, "en " + n);
  });

  await check("tn: число и склонение подставляются из словаря", () => {
    run(ctx, 'setLang("ru")');
    assert.strictEqual(run(ctx, 'tn("n.files", 1)'), "1 файл");
    assert.strictEqual(run(ctx, 'tn("n.files", 3)'), "3 файла");
    assert.strictEqual(run(ctx, 'tn("n.files", 5)'), "5 файлов");
    assert.strictEqual(run(ctx, 'tn("n.findings", 21)'), "21 находка");
    run(ctx, 'setLang("en")');
    assert.strictEqual(run(ctx, 'tn("n.files", 1)'), "1 file");
    assert.strictEqual(run(ctx, 'tn("n.files", 2)'), "2 files");
    assert.strictEqual(run(ctx, 'tn("n.rules", 5081, { n: "5,081" })'), "5,081 rules");
  });

  await check("t: подстановка {имя}, неизвестное имя и неизвестный ключ", () => {
    run(ctx, 'setLang("en")');
    assert.strictEqual(run(ctx, 't("ov.last_scan", { time: "03.12 06:10", files: 1843, threats: 1 })'), "Last scan: 03.12 06:10 — 1843 files, 1 threats.");
    assert.strictEqual(run(ctx, 't("scan.done", {})'), "Done in {seconds} s.");
    assert.strictEqual(run(ctx, 't("no.such.key")'), "no.such.key");
    assert.strictEqual(run(ctx, 't("scan.done", { seconds: "$&" })'), "Done in $& s.", "спецсимволы замены не должны действовать");
    run(ctx, 'setLang("ru")');
    assert.strictEqual(run(ctx, 't("scan.done", { seconds: 4.1 })'), "Готово за 4.1 с.");
  });

  await check("t: нет ключа в английском словаре — берётся русский", () => {
    run(ctx, 'setLang("en"); const saved = I18N.en["log.empty"]; delete I18N.en["log.empty"]; globalThis.__got = t("log.empty"); I18N.en["log.empty"] = saved;');
    assert.strictEqual(ctx.__got, "Журнал пуст.");
  });

  await check("wire: слова ядра показываются на языке окна, незнакомые остаются", () => {
    run(ctx, 'setLang("en")');
    assert.strictEqual(run(ctx, 'wire("verdict", "вредоносно")'), "malicious");
    assert.strictEqual(run(ctx, 'wire("verdict", "скорее безопасно")'), "probably safe");
    assert.strictEqual(run(ctx, 'wire("action", "карантин")'), "quarantine it");
    assert.strictEqual(run(ctx, 'wire("state", "файл на месте")'), "file in place");
    assert.strictEqual(run(ctx, 'wire("state", "что-то новое")'), "что-то новое");
    run(ctx, 'setLang("ru")');
    assert.strictEqual(run(ctx, 'wire("verdict", "вредоносно")'), "вредоносно");
    assert.strictEqual(run(ctx, 'wire("sensor", "работает")'), "работает");
  });

  await check("setLang: неизвестный язык — русский; атрибут lang страницы", () => {
    ctx.document = fakeDocument;
    run(ctx, 'setLang("en")'); assert.strictEqual(documentElement.lang, "en");
    run(ctx, 'setLang("de")'); assert.strictEqual(run(ctx, "getLang()"), "ru"); assert.strictEqual(documentElement.lang, "ru");
  });

  await check("applyStatic: текст, title, placeholder, aria-label", () => {
    const el = new FakeEl("p", { "data-i18n": "scan.stop", "data-i18n-title": "scan.stop", "data-i18n-placeholder": "scan.file", "data-i18n-aria-label": "nav.aria" });
    const root = { querySelectorAll: (sel) => (sel.slice(1, -1) in el.attrs ? [el] : []) };
    run(ctx, 'setLang("en")');
    ctx.__root = root; run(ctx, "applyStatic(__root)");
    assert.strictEqual(el.textContent, "Stop");
    assert.strictEqual(el.attrs.title, "Stop");
    assert.strictEqual(el.attrs.placeholder, "File…");
    assert.strictEqual(el.attrs["aria-label"], "Sections");
    run(ctx, 'setLang("ru")'); run(ctx, "applyStatic(__root)");
    assert.strictEqual(el.textContent, "Остановить");
  });

  /* ---------- загрузка страницы ---------- */
  const OV = (lang, setting) => ({ version: "0.2.17 beta", watch: true, watch_ok: true, service: false, service_state: "missing", service_sensors: [0, 0],
    service_outdated: false, window_outdated: false, triage: true, triage_can: true, quiet_today: 0, autostart: false, theme: "dark", rules: 5081,
    hashes: 1506, bases_date: "03.12.2026", quarantine: 2, today: 1, last_scan: null, recent: [], recent_more: 0, open: 0, open_threats: 0,
    watch_dirs: ["C:\\x"], lang, lang_setting: setting });

  const EXPECT = {
    ru: { hero: "Компьютер под наблюдением", sub: "Проверок ещё не было. Начните с быстрой.", quar: "2 файла", today: "1 находка", svc: "Нет",
      guard: "Слежение включено", watch: "Включено", theme: "Светлая тема", nav: "Обзор", bases: "правил" },
    en: { hero: "This computer is being watched", sub: "No scans yet. Start with a quick scan.", quar: "2 files", today: "1 finding", svc: "None",
      guard: "Watching is on", watch: "On", theme: "Light theme", nav: "Overview", bases: "rules" },
  };
  const DYNAMIC = new Set(["ver", "hero-title", "hero-sub", "guard-text", "boot-title", "boot-text"]);  // тексты, которые страница пишет сама

  for (const lang of ["ru", "en"]) {
    await check("страница запускается на языке «" + lang + "»", async () => {
      const page = makeContext();
      const calls = [];
      let current = { lang, setting: lang };
      const bridge = new Proxy({
        get_lang: async () => current.lang,
        set_lang: async (v) => { calls.push(v); current = { lang: v, setting: v }; return { lang: v, lang_setting: v }; },
        overview: async () => OV(current.lang, current.setting),
        poll: async () => [], incidents: async () => ({ rows: [], total: 0, closed: 0 }), autorun_removed: async () => ({ rows: [], warning: "" }),
        explain: async () => ({ risk: 9, verdict: "вредоносно", action: "карантин", explain: "model text", cached: false, provider: "test" }),
        set_theme: async () => ({}),
      }, { get: (o, k) => (k in o ? o[k] : async () => ({})) });
      page.__bridge = bridge;
      await run(page, "domBoot.start(globalThis.__bridge, 'core')");
      await settle();
      const want = EXPECT[lang];
      assert.strictEqual(documentElement.lang, lang);
      assert.strictEqual(byId["hero-title"].textContent, want.hero);
      assert.strictEqual(byId["hero-sub"].textContent, want.sub);
      assert.strictEqual(byId["t-quar"].textContent, want.quar);
      assert.strictEqual(byId["t-today"].textContent, want.today);
      assert.strictEqual(byId["t-svc"].textContent, want.svc);
      assert.strictEqual(byId["guard-text"].textContent, want.guard);
      assert.strictEqual(byId["t-watch"].textContent, want.watch);
      assert.strictEqual(byId["theme-btn"].textContent, want.theme);
      assert.ok(byId["t-bases"].textContent.includes(want.bases), byId["t-bases"].textContent);
      assert.strictEqual(byId["lang-select"].value, lang);
      assert.strictEqual(byId["boot"].hidden, true);
      assert.strictEqual(byId["app"].inert, false);
      /* вся статическая разметка переведена; строки, которые страница пишет сама, проверены выше */
      for (const el of all) {
        const key = el.attrs["data-i18n"];
        if (key && !DYNAMIC.has(el.id)) assert.strictEqual(el.textContent, I18N_T(page, key), key + " (" + lang + ")");
        const aria = el.attrs["data-i18n-aria-label"];
        if (aria) assert.strictEqual(el.attrs["aria-label"], I18N_T(page, aria), aria);
      }
      /* разбор ИИ: слово вердикта приходит из ядра по-русски и показывается на языке окна */
      run(page, "explain({ path: 'C:\\\\x.exe' })");
      await settle();
      const body = byId["dlg-body"].textContent;
      const verdict = lang === "en" ? "Malicious · risk 9 of 10" : "Вредоносно · риск 9 из 10";
      assert.ok(body.includes(verdict), body);
      assert.ok(body.includes(lang === "en" ? "Advice: quarantine it." : "Совет: карантин."), body);
      assert.strictEqual(byId["dlg-title"].textContent, lang === "en" ? "AI analysis" : "Разбор ИИ");
      /* тексты ожидания ядра */
      for (const kind of ["connecting", "slow", "no-core", "demo-failed"]) {
        run(page, `domBoot.waiting(${JSON.stringify(kind)})`);
        assert.ok(byId["boot-title"].textContent.length > 3);
        assert.strictEqual(/[А-Яа-яЁё]/.test(byId["boot-title"].textContent + byId["boot-text"].textContent), lang === "ru", kind + " " + lang);
      }
      /* переключение языка из списка: вызов моста, новая подпись везде, версия и данные на месте */
      const other = lang === "ru" ? "en" : "ru";
      await page.chooseLang(other);
      await settle();
      assert.deepStrictEqual(calls, [other]);
      assert.strictEqual(documentElement.lang, other);
      assert.strictEqual(byId["hero-title"].textContent, EXPECT[other].hero);
      assert.strictEqual(byId["theme-btn"].textContent, EXPECT[other].theme);
      assert.strictEqual(byId["ver"].textContent, "0.2.17 beta");
      assert.strictEqual(byId["lang-select"].value, other);
    });
  }

  await check("английская страница не показывает кириллицу в готовых подписях", () => {
    const page = makeContext();
    run(page, 'setLang("en")');
    ctxApply(page);
    for (const el of all) {
      const txt = el.attrs["data-i18n"] ? el.textContent : "";
      if (txt && !DYNAMIC.has(el.id)) assert.ok(!/[А-Яа-яЁё]/.test(txt), el.attrs["data-i18n"] + ": " + txt);
    }
  });

  /* ---------- блок обновления на странице «Служба» ---------- */
  const DL = (stage, done, total, error) => ({ stage, done: done || 0, total: total || 0, error: error || "" });
  const UP = (over) => Object.assign({ state: "available", version: "1.2.0", notes: { ru: "Исправления", en: "Fixes" }, error: "", current: "0.2.17 beta", ready: false, download: DL("idle") }, over);
  function updatePage(lang, infos) {
    const timers = [], calls = [];
    const page = makeContext({ setTimeout: (fn, ms) => { timers.push(ms); return timers.length; } });
    run(page, `setLang(${JSON.stringify(lang)})`);
    const queue = infos.slice();
    page.__fake = {
      update_info: async () => { calls.push("info"); return queue.length > 1 ? queue.shift() : queue[0]; },
      update_download: async () => { calls.push("download"); return { started: true, error: "" }; },
      update_install: async () => { calls.push("install"); return { started: true, ok: true, lines: ["done"] }; },
      service_setup: async () => { calls.push("service_setup"); return { started: true, ok: true, lines: [] }; },
    };
    run(page, "api = globalThis.__fake; confirmBox = async () => true");
    return { page, timers, calls };
  }
  const visible = () => !byId["up-box"].hidden;

  await check("обновление: для none, disabled и error блок скрыт", async () => {
    for (const state of ["none", "disabled", "error"]) {
      const { page } = updatePage("en", [UP({ state, error: state === "error" ? "boom" : "" })]);
      byId["up-box"].hidden = false;
      await run(page, "checkUpdate()");
      assert.strictEqual(visible(), false, state);
    }
    const { page } = updatePage("en", [UP({ state: "available" })]);
    await run(page, "checkUpdate()");
    assert.strictEqual(visible(), true);
    page.__fake.update_info = async () => { throw new Error("core busy"); };
    await run(page, "checkUpdate()");  // сбой вызова не ломает страницу
    assert.strictEqual(visible(), true);
  });

  await check("обновление: версия и заметки на языке окна, кнопка «Скачать»", async () => {
    const { page } = updatePage("en", [UP()]);
    await run(page, "checkUpdate()");
    assert.strictEqual(byId["up-title"].textContent, "Version 1.2.0 is available");
    assert.strictEqual(byId["up-notes"].textContent, "Fixes");
    assert.strictEqual(byId["up-download"].hidden, false);
    assert.strictEqual(byId["up-install"].hidden, true);
    assert.strictEqual(byId["up-progress"].hidden, true);
    assert.strictEqual(byId["up-error"].hidden, true);
    const { page: ru } = updatePage("ru", [UP()]);
    await run(ru, "checkUpdate()");
    assert.strictEqual(byId["up-title"].textContent, "Доступна версия 1.2.0");
    assert.strictEqual(byId["up-notes"].textContent, "Исправления");
  });

  await check("обновление: заметки — язык окна, затем en, затем ru; только текст", async () => {
    const cases = [["en", { ru: "Р", en: "E" }, "E"], ["ru", { ru: "Р", en: "E" }, "Р"], ["ru", { en: "E" }, "E"], ["en", { ru: "Р" }, "Р"],
      ["en", { ru: "Р", en: "" }, "Р"], ["en", {}, ""], ["en", { en: "<b>x</b>" }, "<b>x</b>"]];
    for (const [lang, notes, want] of cases) {
      const { page } = updatePage(lang, [UP({ notes })]);
      await run(page, "checkUpdate()");
      assert.strictEqual(byId["up-notes"].textContent, want, lang + " " + JSON.stringify(notes));
      assert.strictEqual(byId["up-notes"].hidden, want === "");
    }
  });

  await check("обновление: скачать, ход, готово, установить — порядок вызовов", async () => {
    const infos = [UP(), UP({ download: DL("downloading", 0, 0) }), UP({ download: DL("downloading", 10 * 1048576, 40 * 1048576) }),
      UP({ download: DL("verifying", 40 * 1048576, 40 * 1048576) }), UP({ ready: true, download: DL("ready", 40 * 1048576, 40 * 1048576) })];
    const { page, timers, calls } = updatePage("en", infos);
    await run(page, "checkUpdate()");
    assert.strictEqual(timers.at(-1), 3600000, "без скачивания опрос редкий");
    await run(page, "downloadUpdate(document.getElementById('up-download'))");
    await settle();
    assert.deepStrictEqual(calls.slice(0, 3), ["info", "download", "info"]);
    assert.strictEqual(byId["up-progress"].textContent, "Connecting to the update server…");
    assert.strictEqual(byId["up-download"].hidden, true, "во время скачивания кнопки «Скачать» нет");
    assert.strictEqual(timers.at(-1), 1000, "пока идёт скачивание — опрос раз в секунду");
    await run(page, "checkUpdate()");
    assert.strictEqual(byId["up-progress"].textContent, "Downloaded 10 of 40 MB (25%).");
    assert.strictEqual(timers.at(-1), 1000);
    await run(page, "checkUpdate()");
    assert.strictEqual(byId["up-progress"].textContent, "Verifying the download…");
    assert.strictEqual(byId["up-install"].hidden, true);
    assert.strictEqual(timers.at(-1), 1000);
    await run(page, "checkUpdate()");
    assert.strictEqual(byId["up-install"].hidden, false);
    assert.strictEqual(byId["up-download"].hidden, true);
    assert.strictEqual(byId["up-progress"].textContent, "The update is downloaded and verified. You can install it.");
    assert.strictEqual(timers.at(-1), 3600000, "опрос остановлен");
    const before = calls.length;
    run(page, "setupService('install', () => api.update_install())");
    await settle();
    assert.deepStrictEqual(calls.slice(before), ["install"], "ставит update_install, не service_setup");
    assert.strictEqual(byId["sv-result"].className, "status ok");
    assert.strictEqual(byId["sv-result"].textContent, "The service was installed.\ndone", "тот же разбор результата, что у кнопки службы");
  });

  await check("обновление: ошибки скачивания и отказ запуска показываются в блоке", async () => {
    const { page } = updatePage("en", [UP({ download: DL("error", 0, 0, "hash mismatch") })]);
    await run(page, "checkUpdate()");
    assert.strictEqual(byId["up-error"].textContent, "hash mismatch");
    assert.strictEqual(byId["up-error"].hidden, false);
    assert.strictEqual(byId["up-download"].hidden, false, "после сбоя можно повторить");
    const { page: p2 } = updatePage("en", [UP({ error: "too old" })]);
    await run(p2, "checkUpdate()");
    assert.strictEqual(byId["up-error"].textContent, "too old");
    p2.__fake.update_info = async () => UP();
    p2.__fake.update_download = async () => ({ started: false, error: "no release" });
    await run(p2, "downloadUpdate(document.getElementById('up-download'))");
    await settle();
    assert.strictEqual(byId["up-error"].hidden, false);
    assert.strictEqual(byId["up-error"].textContent, "no release");
  });

  console.log("i18n_check: " + results.length + " из " + results.length);
})().catch((e) => { console.error(e && e.stack || e); process.exit(1); });

function I18N_T(page, key) { return vm.runInContext("t(" + JSON.stringify(key) + ")", page); }
function ctxApply(page) { page.document = fakeDocument; vm.runInContext("applyStatic(document)", page); }
