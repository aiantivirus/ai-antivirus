"use strict";
/* Окно AI Antivirus. Вся разметка строится узлами DOM: текст из данных никогда не вставляется как HTML.
   Все тексты страницы берутся из i18n.js: t("ключ", {имя: значение}). Здесь русских строк нет (проверяет tests/test_i18n.py);
   слова, которыми обмениваются страница и ядро (вердикты, состояния), лежат в WIRE из i18n.js. */

const $ = (id) => document.getElementById(id);
const LEVEL_TONE = { threat: "bad", suspicious: "warn", clean: "mute" };
const STATUS_TONE = { new: "bad", changed: "warn", removed: "mute", same: "mute" };
/* [подпись, тон] для уровня находки; неизвестный уровень заменяется на fallback */
function lvl(level, fallback) {
  const k = LEVEL_TONE[level] ? level : fallback;
  return [t("level." + k), LEVEL_TONE[k]];
}
const cap = (s) => String(s || "").charAt(0).toUpperCase() + String(s || "").slice(1);
let api = null;
const mem = { autoruns: null, procs: null, watchFound: [], scanFound: [], scanning: false, service: false, scanSummary: null, events: null };
const trustText = () => "\n\n" + t("trust.note") + (mem.service ? "\n" + t("trust.service") : "");
async function trust(f) {
  if (!await confirmBox(t("trust.title"), f.path + trustText(), t("trust.yes"))) return false;
  const r = await api.exclusion_add(f);
  if (r.error) { toast(t("trust.failed"), r.error, "bad"); return false; }
  return true;
}

function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (k === "class") el.className = v;
    else if (k === "on") for (const [ev, fn] of Object.entries(v)) el.addEventListener(ev, fn);
    else if (v !== false && v != null) el.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat()) if (kid != null && kid !== false) el.append(kid);
  return el;
}

function baseName(p) { return String(p || "").split(/[\\/]/).pop() || String(p || ""); }

/* ---------- состояния списка: загрузка, пусто, ошибка ---------- */
function showState(box, kind, title, text) {
  box.replaceChildren(h("div", { class: "state" + (kind === "error" ? " error" : "") },
    kind === "loading" ? h("div", { class: "spinner" }) : null, h("strong", null, title), text || ""));
}
async function load(box, title, fn) {
  const timer = setTimeout(() => showState(box, "loading", title), 200);
  try { return await fn(); }
  catch (e) { showState(box, "error", t("common.failed"), String(e && e.message || e) + " " + t("common.try_again")); return null; }
  finally { clearTimeout(timer); }
}
async function busy(btn, label, fn) {
  if (btn.disabled) return;
  const old = btn.textContent;
  btn.disabled = true; btn.textContent = label;
  try { return await fn(); } finally { btn.disabled = false; btn.textContent = old; }
}

/* ---------- всплывающие сообщения и диалоги ---------- */
function toast(title, text, tone) {
  const el = h("div", { class: "toast " + (tone || "") }, h("strong", null, title), h("span", null, text || ""));
  $("toasts").append(el);
  setTimeout(() => el.remove(), 9000);
}
function dialog(title, body, actions) {
  return new Promise((resolve) => {
    const dlg = $("dlg");
    $("dlg-title").textContent = title;
    $("dlg-body").replaceChildren(...[body].flat());
    const done = (v) => { dlg.close(); resolve(v); };
    $("dlg-actions").replaceChildren(...actions.map((a) =>
      h("button", { type: "button", class: "btn " + (a.cls || ""), on: { click: () => done(a.value) } }, a.label)));
    dlg.oncancel = () => resolve(null);
    dlg.showModal();
    const first = $("dlg-actions").firstElementChild;  /* фокус на безопасном действии: «Отмена» или «Закрыть» */
    if (first) first.focus();
  });
}
function confirmBox(title, text, yes, danger) {
  return dialog(title, text, [{ label: t("common.cancel"), value: false }, { label: yes, value: true, cls: danger ? "btn-danger" : "btn-primary" }]);
}

/* ---------- карточка находки ---------- */
function item(o) {
  const [text, tone] = o.badge;
  return h("div", { class: "item" + (tone === "bad" ? " tone-edge-bad" : tone === "warn" ? " tone-edge-warn" : "") },
    h("span", { class: "badge tone-" + tone }, text),
    h("div", { class: "item-main" },
      h("div", { class: "item-title", title: o.title }, o.title),
      o.sub ? h("div", { class: "item-sub", title: o.sub }, o.sub) : null,
      o.why ? h("div", { class: "item-why tone-" + (tone === "mute" ? "warn" : tone) }, o.why) : null),
    h("div", { class: "item-actions" }, (o.actions || []).map((a) =>
      h("button", { type: "button", class: "btn btn-small " + (a.cls || ""), on: { click: (e) => a.run(e.currentTarget) } }, a.label))));
}

/* «Вредоносно · риск 9 из 10»: слово вердикта приходит из ядра по-русски, показывается на языке окна */
function verdictLine(r) { return t("ai.verdict_line", { verdict: cap(wire("verdict", r.verdict)), risk: r.risk }); }

async function explain(f) {
  const body = h("div", null, h("p", { class: "path" }, f.path), h("div", { class: "spinner" }), h("p", null, t("ai.waiting")));
  const shown = dialog(t("ai.title"), body, [{ label: t("common.close"), value: null }]);
  let r;
  try { r = await api.explain(f); } catch (e) { r = { error: String(e) }; }
  if (!$("dlg").open) return;
  if (r.error) {
    body.replaceChildren(h("p", { class: "verdict tone-warn" }, t("ai.failed")), h("p", null, r.error + "\n\n" + t("ai.rules_stand")));
  } else {
    const tone = r.risk >= 7 ? "bad" : r.risk >= 4 ? "warn" : "ok";
    const fill = h("span");
    body.replaceChildren(
      h("p", { class: "path" }, f.path),
      h("p", { class: "verdict tone-" + tone }, verdictLine(r)),
      h("div", { class: "meter tone-" + tone }, fill),
      h("p", null, r.explain + "\n\n" + t("ai.advice", { action: wire("action", r.action) })),
      r.policy ? h("p", { class: "status bad" }, r.policy) : "",
      h("p", { class: "path" }, [r.cached ? t("ai.cached") : "", r.provider ? t("ai.by", { provider: r.provider }) : "", t("ai.opinion")].filter(Boolean).join(" ")));
    fill.style.transform = "scaleX(0)";
    requestAnimationFrame(() => { fill.style.transform = "scaleX(" + r.risk / 10 + ")"; });
  }
  await shown;
}

/* ---------- лечение автозагрузки ---------- */
const isAutorun = (f) => WIRE.autorunPath.test(f.path || "");
async function autorunOff(f, btn) {
  const cmd = String(f.text || "").split("\n")[0].slice(0, 300);
  const text = f.path + (cmd ? "\n" + cmd : "") + "\n\n" + t("ar.off.body");
  if (!await confirmBox(t("ar.off.title"), text, t("ar.off.yes"))) return false;
  const r = await busy(btn, t("ar.off.busy"), () => api.autorun_off(f));
  if (!r) return false;
  if (r.error) { toast(t("ar.off.failed"), r.error, "bad"); return false; }
  toast(t("ar.off.done"), f.path + " — " + t("ar.off.done_hint"));
  loadRemoved();
  return true;
}
async function loadRemoved() {
  let r;
  try { r = await api.autorun_removed(); } catch (e) { return; }
  const box = $("ar-off");
  $("ar-off-title").hidden = box.hidden = !r.rows.length && !r.warning;
  /* список восстановлен из копии: показать, что последняя запись могла потеряться (рецензия 0.2.7, P2 №5) */
  const warn = r.warning ? [item({ badge: [t("ar.warn.badge"), "bad"], title: t("ar.warn.title"), why: r.warning,
    actions: [{ label: t("ar.warn.ok"), run: async (btn) => { await busy(btn, "…", () => api.autorun_warning_clear()); loadRemoved(); } }] })] : [];
  box.replaceChildren(...warn, ...r.rows.map((m) => item({ badge: m.broken ? [t("ar.removed.broken"), "bad"] : [t("ar.removed.badge"), "mute"], title: m.key,
    sub: (m.value || t("common.empty_cmd")) + " · " + m.time,
    why: m.broken || (m.reasons || []).join("; "), actions: m.broken ? [] : [{ label: t("ar.restore"), cls: "btn-primary", run: async (btn) => {
      if (m.admin && !await confirmBox(t("ar.restore.admin_title"),
        m.key + "\n\n" + (m.value || t("common.empty_cmd")) + "\n\n" + t("ar.restore.admin_body"),
        t("ar.restore"))) return;
      const x = await busy(btn, t("ar.restore.busy"), () => api.autorun_restore(m.id));
      if (!x) return;
      if (x.error) toast(t("ar.restore.failed"), x.error, "bad"); else toast(t("ar.restore.done"), m.key);
      loadRemoved();
      if (!x.error && mem.autoruns) checkAutoruns();
    } }] })));
}

/* свежая карточка файла словами для подтверждения (рецензия 0.2.7, P2 №6) */
function cardText(c) {
  const [text] = lvl(c.level, "clean");
  return t("card.checked", { level: text }) + (c.reasons && c.reasons.length ? " — " + c.reasons.join("; ") : "") + "\nSHA-256: " + c.sha256;
}

/* В карантин из карточки. Нет отпечатка в карточке — окно проверяет файл заново и спрашивает по свежей карточке */
async function quarantineCard(f, btn) {
  let r = await busy(btn, t("quar.moving"), () => api.quarantine_add(f));
  if (r && r.recheck) {
    if (!await confirmBox(t("quar.confirm_title"), f.path + "\n\n" + t("quar.rechecked") + "\n" + cardText(r.recheck), t("quar.yes"))) return false;
    r = await busy(btn, t("quar.moving"), () => api.quarantine_add(Object.assign({}, f, { sha256: r.recheck.sha256 })));
  }
  if (r && r.ok) return true;
  if (r) toast(t("quar.move_failed"), r.error, "bad");
  return false;
}

/* P1 №5: учебные файлы собственных проверок не прячутся, а подписываются — метку может поставить и вредонос */
const labNote = () => " · " + t("find.lab");
/* splice(-1, 1) удалил бы последний элемент: отсутствующий ничего не удаляет */
function forget(store, f) { const i = store ? store.indexOf(f) : -1; if (i >= 0) store.splice(i, 1); }
function findingItem(f, box, store) {
  const [text, tone] = lvl(f.level, "clean");
  const drop = (el) => { el.closest(".item").remove(); forget(store, f); if (!box.children.length) emptyFindings(box); };
  if (!/^[a-z]:\\/i.test(f.path || "")) {  /* событие журнала Windows, а не файл: переносить и исключать нечего */
    return item({ badge: [text, tone], title: f.path, sub: (f.text || "").replace(/\s+/g, " ").slice(0, 300), why: (f.reasons || []).join("; "),
      actions: [{ label: t("act.explain"), run: () => explain(f) }].concat(isAutorun(f) ? [{ label: t("act.autorun_off"),
        run: async (btn) => { if (await autorunOff(f, btn)) { drop(btn); refreshOverview(); } } }] : []) });
  }
  return item({
    badge: [text, tone], title: baseName(f.path), sub: f.path + (f.lab ? labNote() : ""),
    why: (f.reasons || []).join("; ") + (f.ai ? " · " + t("find.ai", { verdict: wire("verdict", f.ai.verdict), risk: f.ai.risk }) : ""),
    actions: [
      { label: t("act.explain"), run: () => explain(f) },
      { label: t("act.quarantine"), cls: "btn-primary", run: async (btn) => {
        if (await quarantineCard(f, btn)) { drop(btn); toast(t("quar.done"), baseName(f.path) + " — " + t("quar.done_hint")); refreshOverview(); }
      } },
      { label: t("act.trust"), run: async (btn) => { if (await trust(f)) drop(btn); } },
    ],
  });
}
function emptyFindings(box) { showState(box, "empty", t("find.none"), t("find.none_hint")); }

/* ---------- язык ---------- */
/* Переключает язык страницы: словарь, подписи разметки, тема-кнопка, выбор в списке. Данные не перечитывает. */
function applyLang(lang, setting) {
  setLang(lang);
  applyStatic(document);
  setTheme(document.documentElement.dataset.theme, false);
  if (setting) $("lang-select").value = setting;
}

/* ---------- обзор ---------- */
/* Первый запуск: человек один раз выбирает, действует ли программа сама при точном совпадении с базой */
async function chooseRespond() {
  const pick = await dialog(t("respond.choose_title"), h("p", null, t("respond.choose_text")),
    [{ label: t("respond.choose_ask"), value: "ask" }, { label: t("respond.choose_auto"), value: "auto", cls: "btn-primary" }]);
  await api.respond_set(pick || "ask");
  refreshOverview();
}
async function refreshOverview() {
  let o;
  try { o = await api.overview(); } catch (e) { $("hero-title").textContent = t("ov.no_core"); $("hero-sub").textContent = String(e); return; }
  if (o.lang && o.lang !== getLang()) applyLang(o.lang, o.lang_setting);
  else if (o.lang_setting) $("lang-select").value = o.lang_setting;
  $("ver").textContent = o.version;
  mem.service = !!o.service;
  setTheme(o.theme || document.documentElement.dataset.theme, false);
  // FR-21: тревога — по всем открытым угрозам за окно инцидентов, а не по пяти файлам за сегодня
  const bad = (o.open_threats || 0) > 0 || o.recent.some((f) => f.level === "threat");
  // FR-07: «под наблюдением» только когда файловый датчик действительно охватывает все папки и пишет журнал
  const full = o.watch && o.watch_ok !== false;
  $("hero").className = "hero " + (bad ? "bad" : full ? "on" : "off");
  $("hero-title").textContent = bad ? t("ov.hero.bad") : full ? t("ov.hero.on")
    : o.watch ? t("ov.hero.partial") : t("ov.hero.off");
  const scan = o.last_scan
    ? t("ov.last_scan", { time: o.last_scan.time, files: o.last_scan.files, threats: o.last_scan.threats })
    : t("ov.no_scans");
  $("hero-sub").textContent = o.watch && !full ? t("ov.sensor", { state: o.watch_state }) + " " + scan : scan;
  $("guard").className = "guard " + (full ? "on" : "off");
  $("guard-text").textContent = !o.watch ? t("guard.off") : !full ? t("guard.partial")
    : o.service ? t("guard.service") : t("guard.on");
  $("watch-mode").className = "status " + (o.service ? "ok" : "");
  $("watch-mode").textContent = o.service ? t("watch.mode.service") : t("watch.mode.self");
  $("t-watch").textContent = o.watch ? t("common.on") : t("common.off");
  for (const id of ["sw-watch", "sw-watch-home"]) $(id).checked = o.watch;
  $("sw-auto").checked = o.autostart;
  $("sw-triage").checked = o.triage; $("sw-triage").disabled = !o.triage_can;
  $("triage-note").textContent = !o.triage_can ? t("triage.unavailable") : o.triage ? t("triage.on") : t("triage.off");
  $("sw-respond").checked = o.respond === "auto";
  $("respond-note").textContent = o.respond === "auto" ? t("respond.on") : t("respond.off");
  if (o.respond_choose && !mem.respondAsked) { mem.respondAsked = true; chooseRespond(); }
  const sens = o.service_sensors || [0, 0];
  $("t-svc").textContent = o.service ? (o.service_outdated ? t("svc.tile.update") : t("svc.tile.running")) : o.service_state === "missing" ? t("svc.tile.none") : svcState(o.service_state, t("svc.tile.nolink"));
  $("t-svc").className = "tile-value" + (o.service ? (o.service_outdated || o.window_outdated || sens[0] < sens[1] ? " tone-warn" : "") : o.service_state === "missing" ? "" : " tone-bad");
  $("t-svc-note").textContent = o.service ? t("svc.tile.sensors", { a: sens[0], b: sens[1] }) + (o.service_outdated ? " · " + t("svc.tile.older_service") : o.window_outdated ? " · " + t("svc.tile.older_window") : "") + "."
    : o.service_state === "missing" ? t("svc.tile.note_missing") : o.service_state === "running" ? t("svc.tile.note_nolink") : t("svc.tile.note_stopped");
  $("t-bases").textContent = tn("n.rules", o.rules, { n: o.rules.toLocaleString(getLang()) });
  $("t-bases-note").textContent = t("bases.note", { hashes: o.hashes.toLocaleString(getLang()), date: o.bases_date });
  $("t-quar").textContent = tn("n.files", o.quarantine);
  $("q-count").hidden = !o.quarantine; $("q-count").textContent = o.quarantine;
  $("t-today").textContent = tn("n.findings", o.today);
  $("t-today-note").textContent = (o.today ? t("today.details") : t("today.quiet")) + (o.quiet_today ? " " + t("today.ai_safe", { n: o.quiet_today }) : "");
  $("watch-dirs").textContent = t("watch.dirs") + "\n" + o.watch_dirs.join("\n");
  const box = $("home-list");
  const open = o.open || 0;
  const openNote = (key, extra) => t(key, Object.assign({ open }, extra));
  $("home-more").textContent = o.open == null ? t("home.incidents_unread", { error: o.open_error || t("home.db_error") })
    : o.recent_more ? t("home.more_today", { found: tn("n.findings", o.recent_more), open })
    : open > o.recent.length ? (o.open_threats ? openNote("home.open_total_threats", { threats: o.open_threats }) : openNote("home.open_total")) : "";
  if (o.recent.length) box.replaceChildren(...o.recent.map((f) => findingItem(f, box, null)));
  else if (o.open == null) showState(box, "error", t("home.collect_failed"), t("home.collect_hint"));
  else if (open) showState(box, "empty", t("home.no_new_today"), o.open_threats ? openNote("home.open_hint_threats", { threats: o.open_threats }) : openNote("home.open_hint"));
  else showState(box, "empty", t("home.clean"), t("home.clean_hint"));
}

/* ---------- инциденты ---------- */
const INC_PAGE = 200;
async function loadIncidents(ev, more) {
  $("inc-index").hidden = false; $("inc-detail").hidden = true;
  mem.inc = 0; // карточка закрыта: её поздние хронология и рассказ уже никуда не пишутся (FR-14)
  mem.incShown = more ? (mem.incShown || INC_PAGE) + INC_PAGE : INC_PAGE;
  const box = $("inc-list");
  const all = $("inc-all").checked;
  $("inc-more").hidden = true; $("inc-page").textContent = "";
  // FR-21: отбор открытых идёт в ядре до ограничения; окно просит первые mem.incShown записей
  const r = await load(box, t("inc.loading"), () => api.incidents(all, 0, mem.incShown));
  if (!r) return;
  $("inc-status").textContent = r.closed
    ? t("inc.closed", { n: r.closed }) + " " + (all ? t("inc.closed_shown") : t("inc.closed_hint"))
    : "";
  if (!r.rows.length) { showState(box, "empty", t("inc.none"), t("inc.none_hint")); return; }
  const total = r.total ?? r.rows.length;
  if (total > r.rows.length) {
    $("inc-page").textContent = t("inc.page", { shown: r.rows.length, total });
    $("inc-more").hidden = false;
  }
  box.replaceChildren(...r.rows.map((x) => item({
    badge: x.closed ? [lvl(x.level, "suspicious")[0], "mute"] : lvl(x.level, "suspicious"), title: baseName(x.path),
    sub: x.path + " · " + x.last + (x.count > 1 ? " · " + tn("n.seen", x.count) : "") + " · " + wire("state", x.state) + (x.hidden ? " · " + t("inc.hidden_by_you") : "") + (x.quiet ? " · " + t("inc.ai_safe") : "") + (x.lab ? labNote() : ""),
    why: x.reasons.join("; "), actions: [{ label: t("inc.open"), cls: "btn-primary", run: () => openIncident(x) }].concat(
      x.closed ? [] : [{ label: t("inc.hide"), run: async () => { await api.incident_hide(x.path); loadIncidents(); } }]) })));
}
async function openIncident(x) {
  $("inc-index").hidden = true; $("inc-detail").hidden = false; $("main").scrollTop = 0;
  $("inc-title").textContent = baseName(x.path);
  $("inc-sub").textContent = x.path + "\n" + lvl(x.level, "suspicious")[0] + " · " + wire("state", x.state) + " · " + x.reasons.join("; ");
  $("inc-story").hidden = true;
  const my = (mem.incSeq = (mem.incSeq || 0) + 1); mem.inc = my; // какая карточка открыта сейчас (FR-14)
  let nodes = [];
  // рассказ ждёт хронологию этой карточки: до неё модель увидела бы пустую историю
  const story = h("button", { type: "button", class: "btn btn-primary", disabled: "", on: { click: (e) => tellStory(e.currentTarget, x, nodes) } }, t("inc.tell"));
  const actions = [story];
  if (x.state === WIRE.state.file_here) {
    actions.push(h("button", { type: "button", class: "btn", on: { click: async (e) => {
      if (await quarantineCard(x, e.currentTarget)) { toast(t("quar.done"), baseName(x.path)); x.state = WIRE.state.quarantined; openIncident(x); refreshOverview(); }
    } } }, t("act.quarantine")));
    actions.push(h("button", { type: "button", class: "btn", on: { click: async () => {
      if (await trust(x)) { x.state = WIRE.state.excluded; openIncident(x); }
    } } }, t("act.trust")));
  }
  if (x.state === WIRE.state.autorun) {
    actions.push(h("button", { type: "button", class: "btn", on: { click: async (e) => {
      if (await autorunOff(x, e.currentTarget)) { x.state = WIRE.state.autorun_off; openIncident(x); refreshOverview(); }
    } } }, t("act.autorun_off")));
  }
  $("inc-actions").replaceChildren(...actions);
  const box = $("inc-timeline");
  const timer = setTimeout(() => { if (mem.inc === my) showState(box, "loading", t("inc.timeline_loading")); }, 200);
  let r;
  try { r = await api.incident(x.path); }
  catch (e) { if (mem.inc === my) showState(box, "error", t("common.failed"), String(e && e.message || e) + " " + t("common.try_again")); return; }
  finally { clearTimeout(timer); if (mem.inc === my) story.disabled = false; }
  if (mem.inc !== my) return; // пока ждали, открыли другую карточку
  nodes = r.nodes;
  if (!nodes.length) { showState(box, "empty", t("inc.no_events"), t("inc.no_events_hint")); return; }
  box.replaceChildren(...nodes.map((n) => h("div", { class: "node k-" + n.kind },
    h("div", { class: "node-time" }, n.time), h("div", { class: "node-title" }, n.title), n.text ? h("div", { class: "node-text" }, n.text) : null)));
}
async function tellStory(btn, x, nodes) {
  const box = $("inc-story"), my = mem.inc;
  box.hidden = false; box.className = "story";
  box.replaceChildren(h("div", { class: "spinner" }), h("p", null, t("story.waiting")));
  const r = await busy(btn, t("story.busy"), () => api.incident_story(x, nodes));
  if (!r || mem.inc !== my) return; // карточку закрыли или открыли другую — рассказ к ней не относится (FR-14)
  if (r.error) { box.className = "story tone-warn"; box.replaceChildren(h("strong", null, t("story.failed")), h("p", null, r.error)); return; }
  const tone = r.risk >= 7 ? "bad" : r.risk >= 4 ? "warn" : "ok";
  box.className = "story tone-" + tone;
  box.replaceChildren(h("strong", { class: "tone-" + tone }, verdictLine(r)),
    h("p", null, r.explain), r.policy ? h("p", { class: "status bad" }, r.policy) : "",
    h("p", { class: "fine-note" }, t("story.note", { action: wire("action", r.action) })));
}

/* ---------- проверка ---------- */
async function startScan(kind) {
  if (mem.scanning) { go("scan"); return; }
  const r = await api.scan(kind);
  if (!r.started) return;
  mem.scanning = true; mem.scanFound = []; mem.scanSummary = null;
  go("scan");
  $("scan-list").replaceChildren();
  $("scan-progress").hidden = false; $("scan-stop").hidden = false;
  $("scan-status").className = "status"; $("scan-status").textContent = t("scan.running");
}
function onScanEvent(ev) {
  if (ev.type === "scan_progress") $("scan-status").textContent = t("scan.progress", { files: ev.files }) + "\n" + ev.path;
  if (ev.type === "scan_found") { mem.scanFound.push(ev.finding); $("scan-list").append(findingItem(ev.finding, $("scan-list"), mem.scanFound)); }
  if (ev.type === "scan_done") {
    mem.scanning = false;
    mem.scanSummary = ev.summary;
    $("scan-progress").hidden = true; $("scan-stop").hidden = true;
    renderScanDone(ev.summary);
    refreshOverview();
  }
}
/* итог проверки: строка состояния и, если находок нет, пояснение в списке */
function renderScanDone(s) {
  const errs = s.errors || 0, partial = Boolean(s.error || s.stopped || errs);
  $("scan-status").className = "status " + (s.threats || s.error ? "bad" : s.suspicious || partial ? "warn" : "ok");
  const head = s.error ? t("scan.aborted", { error: s.error })
    : s.stopped ? t("scan.stopped", { seconds: s.seconds })
    : t("scan.done", { seconds: s.seconds });
  let line = head + " " + t("scan.summary", { files: s.files - errs, threats: s.threats, suspicious: s.suspicious });
  if (errs) line += ", " + t("scan.unreadable", { n: errs });
  line += ".";
  if (errs && s.error_samples && s.error_samples.length) line += "\n" + s.error_samples.map((p) => p[0] + " — " + p[1]).join("\n");
  $("scan-status").textContent = line;
  if (!mem.scanFound.length) {
    if (partial) showState($("scan-list"), s.error ? "error" : "empty", t("scan.partial_title"),
      s.error ? t("scan.partial_error") : s.stopped ? t("scan.partial_stopped") : t("scan.partial_unread"));
    else showState($("scan-list"), "empty", t("scan.clean"), t("scan.clean_hint"));
  }
}
/* смена языка: готовый итог и список проверки пересобираются, ход идущей проверки не трогается */
function rerenderScan() {
  if (mem.scanning) return;
  const box = $("scan-list");
  if (mem.scanFound.length) box.replaceChildren(...mem.scanFound.map((f) => findingItem(f, box, mem.scanFound)));
  else emptyFindings(box);
  if (mem.scanSummary) renderScanDone(mem.scanSummary);
}

/* ---------- слежение ---------- */
async function setWatch(on) { const r = await api.watch_set(on); if (r && r.error) toast(t("watch.switch_failed"), r.error, "bad"); refreshOverview(); }
function renderWatch() {
  const box = $("watch-list");
  if (!mem.watchFound.length) showState(box, "empty", t("watch.none"), t("watch.none_hint"));
  else box.replaceChildren(...mem.watchFound.map((f) => findingItem(f, box, mem.watchFound)));
}

/* ---------- служба ---------- */
const SVC_STATES = ["missing", "running", "stopped", "start_pending", "stop_pending"];
const svcState = (s, other) => SVC_STATES.includes(s) ? t("svc.state." + s) : other;
async function loadService() {
  const box = $("sv-list"), st = $("sv-status");
  const r = await load(box, t("svc.loading"), () => api.service());
  if (!r) return;
  const there = r.state !== "missing";
  const windowOld = !!r.window_old;
  const outdated = there && r.version && r.version !== r.ui_version && !windowOld;
  $("sv-install").textContent = there ? t("svc.update") : t("svc.install");
  $("sv-install").className = "btn" + (!there || outdated ? " btn-primary" : "");
  $("sv-install").disabled = !r.installer || r.test;
  $("sv-remove").hidden = !there || r.test;
  $("sv-pick").hidden = r.test;
  if (!there) { st.className = "status warn"; st.textContent = t("svc.status.missing") + (r.installer ? "" : "\n" + t("svc.status.no_installer")); }
  else if (r.connected) { st.className = "status " + (outdated ? "warn" : "ok"); st.textContent = t("svc.status.running", { started: r.started, checked: r.checked }) + (r.errors ? " " + t("svc.status.unread", { n: r.errors }) : "") + (outdated ? "\n" + t("svc.status.version_differs", { version: r.version, ui: r.ui_version }) : "")
    + (windowOld ? "\n" + t("svc.status.window_old", { ui: r.ui_version, version: r.version }) : "");
    if (windowOld) st.className = "status warn"; }
  else if (r.state === "running") { st.className = "status warn"; st.textContent = t("svc.status.no_link") + (r.error ? "\n" + r.error : " " + t("svc.status.no_link_hint")); }
  else { st.className = "status bad"; st.textContent = t("svc.status.failed", { state: svcState(r.state, r.state) }); }
  const s = r.sensors || {};
  const rows = [[t("svc.row.state"), svcState(r.state, r.state), r.state === "running" ? "ok" : there ? "bad" : "mute"]];
  if (there) rows.push([t("svc.row.version"), r.version || t("svc.row.unknown"), outdated ? "warn" : "mute"]);
  if (r.connected) rows.push(
    [t("svc.row.files"), r.watch ? wire("sensor", s.files) : t("svc.row.watch_off"), !r.watch ? "warn" : String(s.files).startsWith(WIRE.sensorWatching) ? "ok" : "bad"],
    [t("svc.row.runs"), wire("sensor", s.runs), s.runs === WIRE.sensor.ok ? "ok" : "warn"],
    [t("svc.row.scripts"), wire("sensor", s.scripts), s.scripts === WIRE.sensor.ok ? "ok" : "warn"],
    [t("svc.row.autoruns"), wire("sensor", s.autoruns) || t("svc.row.autoruns_old"), String(s.autoruns).startsWith(WIRE.sensor.ok) ? "ok" : "warn"],
    [t("svc.row.channel"), wire("sensor", s.channel), s.channel === WIRE.sensor.ok ? "ok" : "warn"]);
  const b = r.bundle;
  if (b && !r.test) rows.push([t("svc.row.bundle"), b.found ? b.path + (b.version ? " — " + b.version : "") + (b.problem ? "\n" + b.problem : "")
    : t("svc.row.bundle_missing"), b.found && !b.problem ? "mute" : "warn"]);
  if (r.root) rows.push([t("svc.row.root"), r.root + " — " + t("svc.row.root_note"), "mute"]);
  box.replaceChildren(...rows.map(([label, value, tone]) => item({ badge: [label, tone], title: value || "—" })));
}
async function setupService(action, call) {
  const install = action === "install";
  const ok = await confirmBox(install ? t("svc.setup.install_title") : t("svc.setup.remove_title"), install ? t("svc.setup.install_body") : t("svc.setup.remove_body"),
    install ? t("svc.setup.install_yes") : t("svc.setup.remove_yes"), !install);
  if (!ok) return;
  const out = $("sv-result");
  out.hidden = false; out.className = "status";
  out.textContent = install ? t("svc.setup.confirm_install") : t("svc.setup.confirm_remove");
  const r = await busy($(install ? "sv-install" : "sv-remove"), t("svc.setup.busy"), call || (() => api.service_setup(action)));
  if (!r.started) { out.className = "status warn"; out.textContent = t("svc.setup.unchanged", { error: r.error || t("svc.setup.cancelled") }); return; }
  out.className = "status " + (r.ok ? "ok" : "bad");
  out.textContent = (r.ok ? (install ? t("svc.setup.installed") : t("svc.setup.removed")) : t("svc.setup.failed")) + (r.lines.length ? "\n" + r.lines.join("\n") : "");
  for (let i = 0; i < 6; i++) { await new Promise((res) => setTimeout(res, 2000)); if (location.hash === "#service") await loadService(); }
  refreshOverview();
}

/* ---------- обновление программы (docs/UPDATES.md) ----------
   Блок на странице «Служба» скрыт, пока выпуска нет. Страница только спрашивает update_info (он не ждёт сети: проверка
   идёт в фоне в ядре, результат приходит при следующем вызове) и опрашивает его раз в секунду, пока идёт скачивание. */
const UPDATE_RECHECK_MS = 3600000, UPDATE_FIRST_RECHECK_MS = 30000, UPDATE_POLL_MS = 1000;
let updateTimer = 0, updateInfo = null;
const updateNotes = (notes) => { const n = notes || {}; return String(n[getLang()] || n.en || n.ru || ""); };
const updateRunning = (info) => { const st = info && info.download && info.download.stage; return st === "downloading" || st === "verifying"; };
function updateProgressText(d) {
  const mb = (n) => Math.round(n / 1048576);
  if (d.stage === "verifying") return t("up.verifying");
  if (d.total > 0) return t("up.downloading_of", { done: mb(d.done), total: mb(d.total), pct: Math.min(100, Math.floor(d.done * 100 / d.total)) });
  return d.done > 0 ? t("up.downloading", { done: mb(d.done) }) : t("up.connecting");
}
function renderUpdate(info) {
  updateInfo = info;
  const d = (info && info.download) || {}, running = updateRunning(info);
  const show = !!info && (info.state === "available" || running);
  $("up-box").hidden = !show;
  if (!show) return;
  const ready = !!info.ready || d.stage === "ready", notes = updateNotes(info.notes);
  $("up-title").textContent = t("up.title", { version: info.version });
  $("up-notes").hidden = !notes; $("up-notes").textContent = notes;
  const progress = running ? updateProgressText(d) : ready ? t("up.ready") : "";
  $("up-progress").hidden = !progress; $("up-progress").textContent = progress;
  const err = String(info.error || d.error || "");
  $("up-error").hidden = !err; $("up-error").textContent = err;
  $("up-download").hidden = running || ready;
  $("up-install").hidden = !ready || running;
}
function scheduleUpdate(ms) { clearTimeout(updateTimer); updateTimer = setTimeout(checkUpdate, ms); }
async function checkUpdate() {
  let info = null;
  try { info = await api.update_info(); } catch (e) { /* ядро занято: проверим позже, человека это не касается */ }
  if (info && typeof info === "object") renderUpdate(info);
  scheduleUpdate(updateRunning(info) ? UPDATE_POLL_MS : UPDATE_RECHECK_MS);
}
async function downloadUpdate(btn) {
  const r = await busy(btn, t("up.connecting"), () => api.update_download());
  await checkUpdate();
  if (r && !r.started && r.error && !updateRunning(updateInfo)) { $("up-error").hidden = false; $("up-error").textContent = String(r.error); }
}

async function pickBundle() {
  const r = await busy($("sv-pick"), t("svc.pick_busy"), () => api.bundle_pick());
  if (r && r.error) toast(t("svc.pick_failed"), r.error, "bad");
  if (r && r.picked) loadService();
}

/* ---------- автозагрузка ---------- */
async function checkAutoruns() {
  const r = await load($("ar-list"), t("ar.loading"), () => api.autoruns());
  if (r) { mem.autoruns = r; renderAutoruns(); }
}
function renderAutoruns() {
  const r = mem.autoruns, box = $("ar-list"), st = $("ar-status");
  loadRemoved();
  if (!r) { showState(box, "empty", t("common.list_unread"), t("ar.unread_hint")); return; }
  const changes = r.rows.filter((x) => x.status !== "same").length;
  if (!r.has_baseline) { st.className = "status warn"; st.textContent = t("ar.status.no_baseline", { n: r.rows.length }); }
  else if (changes) { st.className = "status bad"; st.textContent = t("ar.status.changes", { changes, n: r.rows.length }); }
  else { st.className = "status ok"; st.textContent = t("ar.status.none", { n: r.rows.length }); }
  const all = $("ar-all").checked || !r.has_baseline;
  const rows = r.rows.filter((x) => all || x.status !== "same" || x.score >= 3);
  if (!rows.length) { showState(box, "empty", t("ar.all_match"), t("ar.all_match_hint")); return; }
  box.replaceChildren(...rows.map((x) => {
    const badge = r.has_baseline ? [t("status." + x.status), STATUS_TONE[x.status]] : [t("ar.entry"), "mute"];
    const f = { kind: WIRE.kindAutorun, path: x.key, text: x.value, reasons: x.reasons, level: x.score >= 3 ? "suspicious" : "clean" };
    return item({ badge: x.status === "same" && x.score >= 3 ? lvl("suspicious", "suspicious") : badge, title: x.key, sub: x.value || t("common.empty_cmd"),
      why: x.reasons.join("; "), actions: [{ label: t("act.explain"), run: () => explain(f) }].concat(x.status === "removed" ? [] : [
        { label: t("act.autorun_off"), run: async (btn) => { if (await autorunOff(f, btn)) checkAutoruns(); } }]) });
  }));
}

/* ---------- процессы ---------- */
async function checkProcs() {
  const r = await load($("pr-list"), t("pr.loading"), () => api.processes());
  if (r) { mem.procs = r.rows; renderProcs(); }
}
function renderProcs() {
  const box = $("pr-list"), st = $("pr-status"), rows = mem.procs;
  if (!rows) { showState(box, "empty", t("common.list_unread"), t("pr.unread_hint")); return; }
  const bad = rows.filter((x) => x.level !== "clean").length, online = rows.filter((x) => x.remote.length).length;
  st.className = "status " + (bad ? "bad" : "ok");
  st.textContent = t("pr.status", { n: rows.length, bad, online });
  const shown = rows.filter((x) => $("pr-all").checked || x.level !== "clean" || (x.remote.length && x.reasons.length));
  if (!shown.length) { showState(box, "empty", t("pr.none"), t("pr.none_hint")); return; }
  box.replaceChildren(...shown.map((x) => {
    let net = x.remote.length ? t("pr.conns", { n: x.remote.length, list: x.remote.slice(0, 2).join(", ") }) : t("pr.no_conns");
    if (x.listen.length) net += " · " + t("pr.listens", { list: x.listen.slice(0, 4).join(", ") });
    return item({ badge: lvl(x.level, "clean"), title: x.name + " (" + x.pid + ") — " + net, sub: x.path, why: x.reasons.join("; "), actions: [
      { label: t("act.explain"), run: () => explain(x) },
      { label: t("pr.end"), cls: "btn-danger", run: async () => {
        if (!await confirmBox(t("pr.end_title"), t("pr.end_body", { name: x.name, pid: x.pid, path: x.path }), t("pr.end_yes"), true)) return;
        const r = await api.kill(x.pid, x.path);
        if (r.error) toast(t("pr.end_failed"), r.error, "bad"); else toast(t("pr.ended"), x.name);
        checkProcs();
      } }].concat(x.level === "clean" || x.windows ? [] : [ /* признак настоящей папки Windows даёт сервер (P2-1) */
      { label: t("pr.end_quarantine"), cls: "btn-danger", run: async (btn) => {
        /* согласие — по свежей проверке файла: карантин сверит именно этот отпечаток (рецензия 0.2.7, P2 №6) */
        const card = await busy(btn, t("pr.checking"), () => api.file_card(x.path));
        if (!card) return;
        if (card.error) { toast(t("pr.not_checked"), card.error, "bad"); return; }
        if (!await confirmBox(t("pr.eq_title"), t("pr.eq_body", { name: x.name, pid: x.pid, path: x.path, card: cardText(card) }), t("pr.eq_yes"), true)) return;
        const r = await busy(btn, t("ar.off.busy"), () => api.kill_quarantine(x.pid, x.path, x.reasons, card.sha256));
        if (r.error) toast(t("common.failed_short"), r.error, "bad"); else toast(t("pr.eq_done"), x.path);
        checkProcs(); refreshOverview();
      } }]) });
  }));
}

/* ---------- события ---------- */
function initEvents() { showState($("ev-list"), "empty", t("ev.unchecked"), t("ev.unchecked_hint")); }
async function checkEvents() {
  const r = await load($("ev-list"), t("ev.loading"), () => api.events(24));
  if (!r) return;
  mem.events = r;
  renderEvents(r);
}
function renderEvents(r) {
  const bad = r.rows.filter((x) => x.level === "threat").length, failed = r.failed || 0, read = r.read ?? 2;
  $("ev-status").className = "status " + (bad ? "bad" : r.rows.length || failed ? "warn" : "ok");
  $("ev-status").textContent = (read ? t("ev.status", { n: r.rows.length, bad }) : t("ev.unread")) + "\n" + r.notes.join("\n");
  if (!r.rows.length) {
    if (!read) showState($("ev-list"), "error", t("ev.none_read"), t("ev.none_read_hint"));
    else if (failed) showState($("ev-list"), "empty", t("ev.partial"), t("ev.partial_hint"));
    else showState($("ev-list"), "empty", t("ev.none"), t("ev.none_hint"));
    return;
  }
  $("ev-list").replaceChildren(...r.rows.map((x) => item({
    badge: lvl(x.level, "clean"), title: x.when + " · " + x.source + (x.count > 1 ? " (×" + x.count + ")" : ""),
    sub: x.text.replace(/\s+/g, " ").slice(0, 300), why: x.reasons.join("; "), actions: [{ label: t("act.explain"), run: () => explain(x) }] })));
}
async function enableLogging() {
  const ok = await confirmBox(t("ev.enable_title"), t("ev.enable_body"), t("ev.enable_yes"), true);
  if (!ok) return;
  const r = await api.enable_logging();
  if (r.ok) toast(t("ev.enabled"), t("ev.enabled_hint", { account: r.account }));
  else toast(t("ev.not_enabled"), r.error || t("ev.no_answer"), "bad");
}

/* ---------- карантин, исключения, базы, журнал ---------- */
async function renderQuarantine() {
  const box = $("q-list");
  const r = await load(box, t("q.loading"), () => api.quarantine_list());
  if (!r) return;
  if (!r.rows.length) { showState(box, "empty", t("q.empty"), t("q.empty_hint")); return; }
  box.replaceChildren(...r.rows.map((m) => item({ badge: [t("q.badge"), "mute"], title: baseName(m.original), sub: m.original + " · " + m.time, why: m.reasons.join("; "), actions: [
    { label: t("q.restore"), cls: "btn-primary", run: async (btn) => {
      const x = await busy(btn, t("ar.restore.busy"), () => api.restore(m.id));
      if (x.error) toast(t("q.restore_failed"), x.error, "bad"); else toast(t("q.restored"), x.path);
      renderQuarantine(); refreshOverview();
    } },
    { label: t("q.delete"), cls: "btn-danger", run: async () => {
      if (!await confirmBox(t("q.delete_title"), baseName(m.original) + "\n\n" + t("q.delete_body"), t("q.delete_yes"), true)) return;
      await api.delete_forever(m.id); renderQuarantine(); refreshOverview();
    } }] })));
}
function renderExclusions(r) {
  const box = $("ex-list");
  if (r.error) toast(t("ex.not_changed"), r.error, "bad");
  $("ex-sync").hidden = !r.missing;
  $("ex-status").className = "status " + (r.missing ? "warn" : "");
  $("ex-status").textContent = r.missing
    ? t("ex.missing", { n: r.missing })
    : r.service ? t("ex.shared") : "";
  const rows = r.paths.map((v) => [t("ex.kind_path"), "path", v]).concat(r.hashes.map((v) => [t("ex.kind_hash"), "hash", v]));
  if (!rows.length) { showState(box, "empty", t("ex.none"), t("ex.none_hint")); return; }
  box.replaceChildren(...rows.map(([label, kind, value]) => item({ badge: [label, "mute"], title: value, actions: [
    { label: t("ex.remove"), run: async () => renderExclusions(await api.exclusion_remove(kind, value)) }] })));
}
async function loadExclusions() { const r = await load($("ex-list"), t("ex.loading"), () => api.exclusions()); if (r) renderExclusions(r); }
async function loadBases() {
  const r = await load($("bs-list"), t("bs.loading"), () => api.bases());
  if (r) renderBases(r.text);
  if (basesPoll) return;
  // долгую загрузку могла начать служба сама или прошлое открытие окна: показываем её ход и здесь
  const p = await basesProgress();
  if (p && p.updating && p.stage && !basesPoll) {
    $("bs-status").className = "status";
    $("bs-status").textContent = t("bs.running");
    startBasesPoll(() => { $("bs-status").textContent = t("bs.finished"); loadBases(); refreshOverview(); });
  }
}
/* Ход долгой загрузки: доля известна — полоса с процентами, нет — бегущая полоса и что именно сейчас делается. */
let basesPoll = 0;
async function basesProgress() { try { return await api.bases_progress(); } catch (e) { return null; } }
function basesProgressText(p) {
  const mb = (n) => Math.round(n / 1048576);
  if (p.stage === "unpack") return t("bs.unpack");
  if (p.stage === "index") return t("bs.index");
  if (p.total > 0) return t("bs.downloaded_of", { done: mb(p.done), total: mb(p.total), pct: Math.min(100, Math.floor(p.done * 100 / p.total)) });
  return p.done > 0 ? t("bs.downloaded", { done: mb(p.done) }) : t("bs.connecting");
}
function showBasesProgress(p) {
  const on = !!(p && p.stage);
  $("bs-progress").hidden = !on;
  if (!on) return;
  const bar = $("bs-bar");
  if (p.stage === "full" && p.total > 0) bar.value = Math.min(100, Math.floor(p.done * 100 / p.total));
  else bar.removeAttribute("value");
  $("bs-progress-text").textContent = basesProgressText(p);
}
function stopBasesPoll() { clearInterval(basesPoll); basesPoll = 0; showBasesProgress(null); }
function startBasesPoll(onDone) {
  if (basesPoll) return;
  const tick = async () => {
    const p = await basesProgress();
    if (!basesPoll || !p) return;
    showBasesProgress(p);
    if (onDone && !p.updating) { stopBasesPoll(); onDone(); }
  };
  basesPoll = setInterval(tick, 2000);
  tick();
}
function renderBases(text) {
  $("bs-list").replaceChildren(...text.split("\n").filter(Boolean).map((line) => {
    const i = line.indexOf(":");
    return item({ badge: [line.slice(0, i), "mute"], title: line.slice(i + 1).trim() });
  }));
  for (const el of $("bs-list").querySelectorAll(".item-title")) el.style.whiteSpace = "normal";
}
async function updateBases(btn, full) {
  $("bs-status").className = "status";
  $("bs-status").textContent = full ? t("bs.start_full") : t("bs.start");
  stopBasesPoll();
  if (full) startBasesPoll();
  let r;
  try { r = await busy(btn, t("bs.busy"), () => api.bases_update(full)); } finally { stopBasesPoll(); }
  if (!r) return;
  $("bs-status").textContent = r.note; renderBases(r.text); refreshOverview();
}
async function loadLog() {
  const box = $("log-list");
  const r = await load(box, t("log.loading"), () => api.log_tail());
  if (!r) return;
  if (!r.lines.length) { box.replaceChildren(h("p", null, t("log.empty"))); return; }
  box.replaceChildren(...r.lines.map((x) => h("p", null, x.time + "  ", h("b", null, x.event), "  " + x.rest)));
}

/* ---------- навигация, тема, язык ---------- */
const PAGES = { home: refreshOverview, incidents: loadIncidents, scan: () => {}, watch: renderWatch, service: loadService, autoruns: renderAutoruns, procs: () => (mem.procs ? renderProcs() : checkProcs()),
  events: () => {}, quarantine: renderQuarantine, exclusions: loadExclusions, bases: loadBases, log: loadLog };
function go(page) { if (location.hash !== "#" + page) location.hash = page; else route(); }
function route() {
  const page = PAGES[location.hash.slice(1)] ? location.hash.slice(1) : "home";
  for (const s of document.querySelectorAll(".page")) s.hidden = s.id !== "page-" + page;
  for (const a of document.querySelectorAll("a[data-page]")) {
    if (a.dataset.page === page) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
  }
  $("main").scrollTop = 0;
  if (api) PAGES[page]();
}
function setTheme(theme, save) {
  document.documentElement.dataset.theme = theme;
  $("theme-btn").textContent = theme === "dark" ? t("theme.light") : t("theme.dark");
  if (save && api) api.set_theme(theme);
}
/* Выбор языка в боковой панели: сохраняется в настройках, страница перерисовывается на новом языке */
async function chooseLang(value) {
  const r = await api.set_lang(value);
  applyLang(r.lang, r.lang_setting);
  rerenderScan();
  if (updateInfo) renderUpdate(updateInfo);
  if (mem.events) renderEvents(mem.events); else initEvents();
  const page = location.hash.slice(1);
  if (PAGES[page] && PAGES[page] !== refreshOverview) refreshOverview();  // обзорные тексты боковой панели и слежения
  route();
}

async function poll() {
  try {
    for (const ev of await api.poll()) {
      if (ev.type.startsWith("scan_")) onScanEvent(ev);
      else if (ev.type === "watch_found") {
        mem.watchFound.unshift(ev.finding); renderWatch(); refreshOverview();
        const lv = lvl(ev.finding.level, "suspicious"), ai = ev.finding.ai;
        toast(lv[0] + ": " + baseName(ev.finding.path), ev.finding.reasons.join("; ") + (ai ? ". " + t("find.ai", { verdict: wire("verdict", ai.verdict), risk: ai.risk }) + "." : ""), ai && ai.verdict === WIRE.verdict.malicious ? "bad" : lv[1]);
      } else if (ev.type === "nav") go(ev.page);
      else if (ev.type === "quick") startScan("quick");
      else if (ev.type === "overview") refreshOverview();
      else if (ev.type === "toast") toast(ev.title, ev.text, ev.tone);
      else if (ev.type === "auto_done") toast(t("respond.done_title"), t(ev.killed ? "respond.done_killed" : "respond.done_text", { name: ev.name }), "bad");
    }
  } catch (e) { /* окно закрывается или ядро занято: следующий опрос повторит */ }
  setTimeout(poll, 700);
}

function start(bridge) {
  api = bridge;
  for (const b of document.querySelectorAll("[data-act]")) b.addEventListener("click", () => startScan({ quick: "quick", full: "full", "scan-folder": "folder", "scan-file": "file" }[b.dataset.act]));
  $("scan-stop").addEventListener("click", () => api.scan_stop());
  for (const id of ["sw-watch", "sw-watch-home"]) $(id).addEventListener("change", (e) => setWatch(e.target.checked));
  $("sw-auto").addEventListener("change", async (e) => { const r = await api.autostart_set(e.target.checked); e.target.checked = r.autostart; if (r.error) toast(t("sw.autostart_toast"), r.error, "bad"); });
  $("sw-triage").addEventListener("change", async (e) => { await api.triage_set(e.target.checked); refreshOverview(); });
  $("sw-respond").addEventListener("change", async (e) => { await api.respond_set(e.target.checked ? "auto" : "ask"); refreshOverview(); });
  $("ar-check").addEventListener("click", checkAutoruns);
  $("ar-all").addEventListener("change", renderAutoruns);
  $("ar-accept").addEventListener("click", async () => {
    if (!mem.autoruns) { toast(t("ar.baseline"), t("ar.baseline_first")); return; }
    if (!await confirmBox(t("ar.accept_title"), t("ar.accept_body", { n: tn("n.entries", mem.autoruns.rows.length) }), t("ar.accept_yes"))) return;
    await api.accept_baseline(); checkAutoruns();
  });
  $("pr-check").addEventListener("click", checkProcs);
  $("pr-all").addEventListener("change", renderProcs);
  $("ev-check").addEventListener("click", checkEvents);
  $("ev-enable").addEventListener("click", enableLogging);
  $("ex-dir").addEventListener("click", async () => renderExclusions(await api.exclusion_pick("dir")));
  $("ex-file").addEventListener("click", async () => renderExclusions(await api.exclusion_pick("file")));
  $("ex-sync").addEventListener("click", async (e) => renderExclusions(await busy(e.currentTarget, t("ex.sync_busy"), () => api.exclusions_sync())));
  $("inc-all").addEventListener("change", loadIncidents);
  $("bs-update").addEventListener("click", (e) => updateBases(e.currentTarget, false));
  $("bs-full").addEventListener("click", (e) => updateBases(e.currentTarget, true));
  $("log-refresh").addEventListener("click", loadLog);
  $("sv-install").addEventListener("click", () => setupService("install"));
  $("sv-remove").addEventListener("click", () => setupService("remove"));
  $("sv-pick").addEventListener("click", pickBundle);
  $("sv-refresh").addEventListener("click", loadService);
  $("up-download").addEventListener("click", (e) => downloadUpdate(e.currentTarget));
  $("up-install").addEventListener("click", () => setupService("install", () => api.update_install()));
  $("inc-refresh").addEventListener("click", loadIncidents);
  $("inc-more").addEventListener("click", () => loadIncidents(null, true));
  $("inc-back").addEventListener("click", loadIncidents);
  $("theme-btn").addEventListener("click", () => setTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark", true));
  $("lang-select").addEventListener("change", (e) => chooseLang(e.target.value));
  window.addEventListener("hashchange", route);
  emptyFindings($("scan-list")); initEvents();
  refreshOverview().then(route);
  poll();
  setTimeout(checkUpdate, 0);  /* после первого экрана и без ожидания: update_info ядра не держит сеть */
  setTimeout(checkUpdate, UPDATE_FIRST_RECHECK_MS);  /* первая проверка идёт в фоне, её итог виден при следующем вызове */
}

/* ---------- запуск (FR-08) ----------
   Рабочее окно обслуживает только настоящий мост к ядру. Пока его нет, экран закрыт ожиданием, через 5 с
   ожидание говорит, что ядро не отвечает, и даёт повторить; мост, пришедший позже, всё равно подключается.
   Демо на выдуманных данных — только явной точкой входа index.html?demo и только вне программы. */
const BOOT_WAIT_MS = 5000;

function bridgeOf(w) {
  const b = w.pywebview && w.pywebview.api;
  return b && typeof b.overview === "function" ? b : null;
}

function boot(w, ui) {
  let started = false, poller = null;
  const go = (bridge, backend) => {
    if (started) return true;
    started = true;
    if (poller !== null) w.clearInterval(poller);
    ui.start(bridge, backend);
    return true;
  };
  const tryBridge = () => { const b = bridgeOf(w); return b ? go(b, "core") : false; };
  if (tryBridge()) return;
  if (!w.pywebview && /(^|[?&])demo(=|&|$)/.test(w.location.search || "")) {
    ui.loadDemo(() => { if (w.mockApi) go(w.mockApi, "demo"); else ui.waiting("demo-failed"); });
    return;
  }
  ui.waiting("connecting");
  w.addEventListener("pywebviewready", tryBridge);
  poller = w.setInterval(tryBridge, 250);
  w.setTimeout(() => { if (!started) ui.waiting(w.pywebview ? "slow" : "no-core"); }, BOOT_WAIT_MS);
  ui.onRetry(() => { if (!tryBridge()) w.location.reload(); });
}

/* [ключ заголовка, ключ текста, показывать ли «Повторить»] */
const BOOT_TEXT = {
  connecting: ["boot.connecting.title", "boot.connecting.text", false],
  slow: ["boot.slow.title", "boot.slow.text", true],
  "no-core": ["boot.no_core.title", "boot.no_core.text", true],
  "demo-failed": ["boot.demo_failed.title", "boot.demo_failed.text", false],
};

const domBoot = {
  async start(bridge, backend) {
    /* язык — до того, как экран откроется: русский запасной текст разметки не мелькает у англоязычного человека */
    try { if (typeof bridge.get_lang === "function") applyLang(await bridge.get_lang()); } catch (e) { /* язык по умолчанию */ }
    document.documentElement.dataset.backend = backend;
    $("boot").hidden = true;
    $("app").inert = false;
    $("demo-banner").hidden = backend !== "demo";
    start(bridge);
  },
  waiting(kind) {
    const [title, text, retry] = BOOT_TEXT[kind];
    $("boot").hidden = false;
    $("boot-title").textContent = t(title);
    $("boot-text").textContent = t(text);
    $("boot-retry").hidden = !retry;
  },
  loadDemo(done) {
    const s = document.createElement("script");
    s.src = "mock.js";
    s.addEventListener("load", done);
    s.addEventListener("error", () => this.waiting("demo-failed"));
    document.body.append(s);
  },
  onRetry(fn) { $("boot-retry").addEventListener("click", fn); },
};

if (typeof document !== "undefined") boot(window, domBoot);
