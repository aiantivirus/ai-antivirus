"use strict";
/* Окно AI Antivirus. Вся разметка строится узлами DOM: текст из данных никогда не вставляется как HTML. */

const $ = (id) => document.getElementById(id);
const LEVEL = { threat: ["Угроза", "bad"], suspicious: ["Подозрительно", "warn"], clean: ["Норма", "mute"] };
const STATUS = { new: ["Новое", "bad"], changed: ["Изменено", "warn"], removed: ["Исчезло", "mute"], same: ["Без изменений", "mute"] };
let api = null;
const mem = { autoruns: null, procs: null, watchFound: [], scanFound: [], scanning: false, service: false };
const TRUST_TEXT = () => "\n\nДелайте это, только если уверены, что файл ваш и безопасен." + (mem.service ? "\nСлужба примет исключение только после подтверждения Windows." : "");
async function trust(f) {
  if (!await confirmBox("Больше не предупреждать?", f.path + TRUST_TEXT(), "Доверять")) return false;
  const r = await api.exclusion_add(f);
  if (r.error) { toast("Исключение не добавлено", r.error, "bad"); return false; }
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
  catch (e) { showState(box, "error", "Не получилось", String(e && e.message || e) + " Попробуйте ещё раз."); return null; }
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
  return dialog(title, text, [{ label: "Отмена", value: false }, { label: yes, value: true, cls: danger ? "btn-danger" : "btn-primary" }]);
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

async function explain(f) {
  const body = h("div", null, h("p", { class: "path" }, f.path), h("div", { class: "spinner" }), h("p", null, "Модель разбирает находку. Обычно это 10–30 секунд."));
  const shown = dialog("Разбор ИИ", body, [{ label: "Закрыть", value: null }]);
  let r;
  try { r = await api.explain(f); } catch (e) { r = { error: String(e) }; }
  if (!$("dlg").open) return;
  if (r.error) {
    body.replaceChildren(h("p", { class: "verdict tone-warn" }, "Разбор не получился"), h("p", null, r.error + "\n\nВердикт правил антивируса остаётся в силе."));
  } else {
    const tone = r.risk >= 7 ? "bad" : r.risk >= 4 ? "warn" : "ok";
    const fill = h("span");
    body.replaceChildren(
      h("p", { class: "path" }, f.path),
      h("p", { class: "verdict tone-" + tone }, r.verdict[0].toUpperCase() + r.verdict.slice(1) + " · риск " + r.risk + " из 10"),
      h("div", { class: "meter tone-" + tone }, fill),
      h("p", null, r.explain + "\n\nСовет: " + r.action + "."),
      r.policy ? h("p", { class: "status bad" }, r.policy) : "",
      h("p", { class: "path" }, (r.cached ? "Ответ взят из кэша. " : "") + (r.provider ? "Разбирала " + r.provider + ". " : "") + "Это мнение модели: файл она не трогает, решение за вами."));
    fill.style.transform = "scaleX(0)";
    requestAnimationFrame(() => { fill.style.transform = "scaleX(" + r.risk / 10 + ")"; });
  }
  await shown;
}

/* ---------- лечение автозагрузки ---------- */
const isAutorun = (f) => /^(Реестр |Папка автозагрузки|Задача )/.test(f.path || "");
async function autorunOff(f, btn) {
  const cmd = String(f.text || "").split("\n")[0].slice(0, 300);
  const text = f.path + (cmd ? "\n" + cmd : "") + "\n\nЗапись перестанет запускаться при входе в Windows. Она сохранится в списке «Убранные записи» "
    + "на странице «Автозагрузка», вернуть её можно одной кнопкой. Для записей всего компьютера Windows спросит подтверждение."
    + "\n\nЕсли не уверены, сначала нажмите «Объяснить».";
  if (!await confirmBox("Убрать из автозагрузки?", text, "Убрать")) return false;
  const r = await busy(btn, "Убираю…", () => api.autorun_off(f));
  if (!r) return false;
  if (r.error) { toast("Запись не убрана", r.error, "bad"); return false; }
  toast("Запись убрана из автозагрузки", f.path + " — вернуть можно на странице «Автозагрузка».");
  loadRemoved();
  return true;
}
async function loadRemoved() {
  let r;
  try { r = await api.autorun_removed(); } catch (e) { return; }
  const box = $("ar-off");
  $("ar-off-title").hidden = box.hidden = !r.rows.length && !r.warning;
  /* список восстановлен из копии: показать, что последняя запись могла потеряться (рецензия 0.2.7, P2 №5) */
  const warn = r.warning ? [item({ badge: ["Внимание", "bad"], title: "Список убранных записей восстановлен из копии", why: r.warning,
    actions: [{ label: "Понятно", run: async (btn) => { await busy(btn, "…", () => api.autorun_warning_clear()); loadRemoved(); } }] })] : [];
  box.replaceChildren(...warn, ...r.rows.map((m) => item({ badge: m.broken ? ["Не вернуть", "bad"] : ["Убрана", "mute"], title: m.key,
    sub: (m.value || "(пустая команда)") + " · " + m.time,
    why: m.broken || (m.reasons || []).join("; "), actions: m.broken ? [] : [{ label: "Вернуть", cls: "btn-primary", run: async (btn) => {
      if (m.admin && !await confirmBox("Вернуть запись с правами администратора?",
        m.key + "\n\n" + (m.value || "(пустая команда)") + "\n\nВернёт служба ровно то, что сохранила при отключении. Windows попросит подтверждение.",
        "Вернуть")) return;
      const x = await busy(btn, "Возвращаю…", () => api.autorun_restore(m.id));
      if (!x) return;
      if (x.error) toast("Запись не возвращена", x.error, "bad"); else toast("Запись возвращена в автозагрузку", m.key);
      loadRemoved();
      if (!x.error && mem.autoruns) checkAutoruns();
    } }] })));
}

/* свежая карточка файла словами для подтверждения (рецензия 0.2.7, P2 №6) */
function cardText(c) {
  const [lvl] = LEVEL[c.level] || LEVEL.clean;
  return "Проверен сейчас: " + lvl + (c.reasons && c.reasons.length ? " — " + c.reasons.join("; ") : "") + "\nSHA-256: " + c.sha256;
}

/* В карантин из карточки. Нет отпечатка в карточке — окно проверяет файл заново и спрашивает по свежей карточке */
async function quarantineCard(f, btn) {
  let r = await busy(btn, "Переношу…", () => api.quarantine_add(f));
  if (r && r.recheck) {
    if (!await confirmBox("Перенести в карантин?", f.path + "\n\nВ карточке не было отпечатка файла, поэтому он проверен заново.\n" + cardText(r.recheck), "В карантин")) return false;
    r = await busy(btn, "Переношу…", () => api.quarantine_add(Object.assign({}, f, { sha256: r.recheck.sha256 })));
  }
  if (r && r.ok) return true;
  if (r) toast("Не удалось перенести", r.error, "bad");
  return false;
}

/* P1 №5: учебные файлы собственных проверок не прячутся, а подписываются — метку может поставить и вредонос */
const LAB_NOTE = " · учебная: имя как у файла проверки самой программы";
/* splice(-1, 1) удалил бы последний элемент: отсутствующий ничего не удаляет */
function forget(store, f) { const i = store ? store.indexOf(f) : -1; if (i >= 0) store.splice(i, 1); }
function findingItem(f, box, store) {
  const [text, tone] = LEVEL[f.level] || LEVEL.clean;
  const drop = (el) => { el.closest(".item").remove(); forget(store, f); if (!box.children.length) emptyFindings(box); };
  if (!/^[a-z]:\\/i.test(f.path || "")) {  /* событие журнала Windows, а не файл: переносить и исключать нечего */
    return item({ badge: [text, tone], title: f.path, sub: (f.text || "").replace(/\s+/g, " ").slice(0, 300), why: (f.reasons || []).join("; "),
      actions: [{ label: "Объяснить", run: () => explain(f) }].concat(isAutorun(f) ? [{ label: "Убрать из автозагрузки…",
        run: async (btn) => { if (await autorunOff(f, btn)) { drop(btn); refreshOverview(); } } }] : []) });
  }
  return item({
    badge: [text, tone], title: baseName(f.path), sub: f.path + (f.lab ? LAB_NOTE : ""), why: (f.reasons || []).join("; ") + (f.ai ? " · ИИ: " + f.ai.verdict + ", риск " + f.ai.risk + " из 10" : ""),
    actions: [
      { label: "Объяснить", run: () => explain(f) },
      { label: "В карантин", cls: "btn-primary", run: async (btn) => {
        if (await quarantineCard(f, btn)) { drop(btn); toast("Файл в карантине", baseName(f.path) + " — вернуть можно на странице «Карантин»."); refreshOverview(); }
      } },
      { label: "Доверять", run: async (btn) => { if (await trust(f)) drop(btn); } },
    ],
  });
}
function emptyFindings(box) { showState(box, "empty", "Находок нет", "Здесь появятся подозрительные файлы."); }

/* ---------- обзор ---------- */
async function refreshOverview() {
  let o;
  try { o = await api.overview(); } catch (e) { $("hero-title").textContent = "Нет связи с ядром программы"; $("hero-sub").textContent = String(e); return; }
  $("ver").textContent = o.version;
  mem.service = !!o.service;
  setTheme(o.theme || document.documentElement.dataset.theme, false);
  // FR-21: тревога — по всем открытым угрозам за окно инцидентов, а не по пяти файлам за сегодня
  const bad = (o.open_threats || 0) > 0 || o.recent.some((f) => f.level === "threat");
  // FR-07: «под наблюдением» только когда файловый датчик действительно охватывает все папки и пишет журнал
  const full = o.watch && o.watch_ok !== false;
  $("hero").className = "hero " + (bad ? "bad" : full ? "on" : "off");
  $("hero-title").textContent = bad ? "Есть находки, которые стоит посмотреть" : full ? "Компьютер под наблюдением"
    : o.watch ? "Слежение работает не полностью" : "Слежение выключено";
  const scan = o.last_scan
    ? "Последняя проверка: " + o.last_scan.time + " — файлов " + o.last_scan.files + ", угроз " + o.last_scan.threats + "."
    : "Проверок ещё не было. Начните с быстрой.";
  $("hero-sub").textContent = o.watch && !full ? "Датчик новых файлов: " + o.watch_state + ". " + scan : scan;
  $("guard").className = "guard " + (full ? "on" : "off");
  $("guard-text").textContent = !o.watch ? "Слежение выключено" : !full ? "Слежение неполное"
    : o.service ? "Следит служба Windows" : "Слежение включено";
  $("watch-mode").className = "status " + (o.service ? "ok" : "");
  $("watch-mode").textContent = o.service
    ? "Следит служба Windows: работает без входа в систему и при закрытом окне. Кроме папок она видит запуски программ, скрипты PowerShell и новые записи автозагрузки."
    : "Следит сама программа, пока вы вошли в Windows и она запущена (окно или значок в трее). Чтобы слежение не зависело от входа, установите службу на странице «Служба».";
  $("t-watch").textContent = o.watch ? "Включено" : "Выключено";
  for (const id of ["sw-watch", "sw-watch-home"]) $(id).checked = o.watch;
  $("sw-auto").checked = o.autostart;
  $("sw-triage").checked = o.triage; $("sw-triage").disabled = !o.triage_can;
  $("triage-note").textContent = !o.triage_can
    ? "Сортировка недоступна: в настройках разбора выбран только Claude, а тратить подписку без вашего нажатия программа не станет."
    : o.triage ? "Подозрительную находку программа сама отправляет модели (путь, сработавшие правила, начало текста скрипта или команды). Явно безопасное не показывает — оно остаётся в журнале и в закрытых инцидентах. Угрозы показываются сразу, без модели."
    : "Сортировка выключена: каждая подозрительная находка показывается сразу, модель разбирает её только по кнопке «Объяснить».";
  const sens = o.service_sensors || [0, 0];
  $("t-svc").textContent = o.service ? (o.service_outdated ? "Обновите" : "Работает") : o.service_state === "missing" ? "Нет" : (SVC_STATE[o.service_state] || "Нет связи");
  $("t-svc").className = "tile-value" + (o.service ? (o.service_outdated || o.window_outdated || sens[0] < sens[1] ? " tone-warn" : "") : o.service_state === "missing" ? "" : " tone-bad");
  $("t-svc-note").textContent = o.service ? "Датчики: " + sens[0] + " из " + sens[1] + (o.service_outdated ? " · версия старее окна" : o.window_outdated ? " · окно старее службы, перезапустите окно" : "") + "."
    : o.service_state === "missing" ? "Не установлена: слежение идёт, только пока вы в Windows." : o.service_state === "running" ? "Окно ещё не связалось со службой." : "Служба установлена, но не работает.";
  $("t-bases").textContent = o.rules.toLocaleString("ru") + " правил";
  $("t-bases-note").textContent = o.hashes.toLocaleString("ru") + " хэшей · обновлены " + o.bases_date;
  $("t-quar").textContent = o.quarantine + " " + plural(o.quarantine, "файл", "файла", "файлов");
  $("q-count").hidden = !o.quarantine; $("q-count").textContent = o.quarantine;
  $("t-today").textContent = o.today + " " + plural(o.today, "находка", "находки", "находок");
  $("t-today-note").textContent = (o.today ? "Подробности — в журнале." : "Тихий день.") + (o.quiet_today ? " ИИ счёл безопасными: " + o.quiet_today + "." : "");
  $("watch-dirs").textContent = "Наблюдаемые папки:\n" + o.watch_dirs.join("\n");
  const box = $("home-list");
  const open = o.open || 0;
  $("home-more").textContent = o.open == null ? "Список инцидентов не прочитан: " + (o.open_error || "ошибка базы") + "."
    : o.recent_more ? "Ещё " + o.recent_more + " " + plural(o.recent_more, "находка", "находки", "находок") + " за сегодня и всего открытых инцидентов: " + open + " — на странице «Инциденты»."
    : open > o.recent.length ? "Всего открытых инцидентов: " + open + (o.open_threats ? ", угроз среди них: " + o.open_threats : "") + " — на странице «Инциденты»." : "";
  if (o.recent.length) box.replaceChildren(...o.recent.map((f) => findingItem(f, box, null)));
  else if (o.open == null) showState(box, "error", "Не удалось собрать находки", "Откройте страницу «Инциденты» или журнал.");
  else if (open) showState(box, "empty", "Новых файлов на месте сегодня нет", "Открытых инцидентов: " + open + (o.open_threats ? ", из них угроз: " + o.open_threats : "") + ". Посмотрите их на странице «Инциденты».");
  else showState(box, "empty", "Пока чисто", "Запустите быструю проверку — она занимает около минуты.");
}
function plural(n, one, few, many) {
  const a = n % 10, b = n % 100;
  return a === 1 && b !== 11 ? one : a >= 2 && a <= 4 && (b < 12 || b > 14) ? few : many;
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
  const r = await load(box, "Собираю находки…", () => api.incidents(all, 0, mem.incShown));
  if (!r) return;
  $("inc-status").textContent = r.closed
    ? "Закрытых записей: " + r.closed + " — файла уже нет, объект в исключениях, запись скрыта вами или ИИ счёл находку безопасной. " + (all ? "Сейчас они показаны." : "Показать их — галочкой «Показать закрытые».")
    : "";
  if (!r.rows.length) { showState(box, "empty", "Открытых инцидентов нет", "Когда антивирус что-то найдёт, здесь появится находка вместе с её историей."); return; }
  const total = r.total ?? r.rows.length;
  if (total > r.rows.length) {
    $("inc-page").textContent = "Показаны " + r.rows.length + " из " + total + ", сначала свежие.";
    $("inc-more").hidden = false;
  }
  box.replaceChildren(...r.rows.map((x) => item({
    badge: x.closed ? [(LEVEL[x.level] || LEVEL.suspicious)[0], "mute"] : LEVEL[x.level] || LEVEL.suspicious, title: baseName(x.path),
    sub: x.path + " · " + x.last + (x.count > 1 ? " · замечен " + x.count + " " + plural(x.count, "раз", "раза", "раз") : "") + " · " + x.state + (x.hidden ? " · скрыта вами" : "") + (x.quiet ? " · ИИ счёл безопасным" : "") + (x.lab ? LAB_NOTE : ""),
    why: x.reasons.join("; "), actions: [{ label: "Открыть историю", cls: "btn-primary", run: () => openIncident(x) }].concat(
      x.closed ? [] : [{ label: "Скрыть", run: async () => { await api.incident_hide(x.path); loadIncidents(); } }]) })));
}
async function openIncident(x) {
  $("inc-index").hidden = true; $("inc-detail").hidden = false; $("main").scrollTop = 0;
  $("inc-title").textContent = baseName(x.path);
  $("inc-sub").textContent = x.path + "\n" + (LEVEL[x.level] || LEVEL.suspicious)[0] + " · " + x.state + " · " + x.reasons.join("; ");
  $("inc-story").hidden = true;
  const my = (mem.incSeq = (mem.incSeq || 0) + 1); mem.inc = my; // какая карточка открыта сейчас (FR-14)
  let nodes = [];
  // рассказ ждёт хронологию этой карточки: до неё модель увидела бы пустую историю
  const story = h("button", { type: "button", class: "btn btn-primary", disabled: "", on: { click: (e) => tellStory(e.currentTarget, x, nodes) } }, "Рассказать, что произошло (ИИ)");
  const actions = [story];
  if (x.state === "файл на месте") {
    actions.push(h("button", { type: "button", class: "btn", on: { click: async (e) => {
      if (await quarantineCard(x, e.currentTarget)) { toast("Файл в карантине", baseName(x.path)); x.state = "в карантине"; openIncident(x); refreshOverview(); }
    } } }, "В карантин"));
    actions.push(h("button", { type: "button", class: "btn", on: { click: async () => {
      if (await trust(x)) { x.state = "в исключениях"; openIncident(x); }
    } } }, "Доверять"));
  }
  if (x.state === "запись автозагрузки") {
    actions.push(h("button", { type: "button", class: "btn", on: { click: async (e) => {
      if (await autorunOff(x, e.currentTarget)) { x.state = "убрана из автозагрузки"; openIncident(x); refreshOverview(); }
    } } }, "Убрать из автозагрузки…"));
  }
  $("inc-actions").replaceChildren(...actions);
  const box = $("inc-timeline");
  const timer = setTimeout(() => { if (mem.inc === my) showState(box, "loading", "Собираю хронологию: журнал, запуски, автозагрузка, процессы…"); }, 200);
  let r;
  try { r = await api.incident(x.path); }
  catch (e) { if (mem.inc === my) showState(box, "error", "Не получилось", String(e && e.message || e) + " Попробуйте ещё раз."); return; }
  finally { clearTimeout(timer); if (mem.inc === my) story.disabled = false; }
  if (mem.inc !== my) return; // пока ждали, открыли другую карточку
  nodes = r.nodes;
  if (!nodes.length) { showState(box, "empty", "Событий не найдено", "О файле известно только то, что он был замечен."); return; }
  box.replaceChildren(...nodes.map((n) => h("div", { class: "node k-" + n.kind },
    h("div", { class: "node-time" }, n.time), h("div", { class: "node-title" }, n.title), n.text ? h("div", { class: "node-text" }, n.text) : null)));
}
async function tellStory(btn, x, nodes) {
  const box = $("inc-story"), my = mem.inc;
  box.hidden = false; box.className = "story";
  box.replaceChildren(h("div", { class: "spinner" }), h("p", null, "Модель читает хронологию. Обычно это 10–30 секунд."));
  const r = await busy(btn, "Модель думает…", () => api.incident_story(x, nodes));
  if (!r || mem.inc !== my) return; // карточку закрыли или открыли другую — рассказ к ней не относится (FR-14)
  if (r.error) { box.className = "story tone-warn"; box.replaceChildren(h("strong", null, "Рассказ не получился"), h("p", null, r.error)); return; }
  const tone = r.risk >= 7 ? "bad" : r.risk >= 4 ? "warn" : "ok";
  box.className = "story tone-" + tone;
  box.replaceChildren(h("strong", { class: "tone-" + tone }, r.verdict[0].toUpperCase() + r.verdict.slice(1) + " · риск " + r.risk + " из 10"),
    h("p", null, r.explain), r.policy ? h("p", { class: "status bad" }, r.policy) : "",
    h("p", { class: "fine-note" }, "Совет: " + r.action + ". Это мнение модели по хронологии; действия выполняете вы."));
}

/* ---------- проверка ---------- */
async function startScan(kind) {
  if (mem.scanning) { go("scan"); return; }
  const r = await api.scan(kind);
  if (!r.started) return;
  mem.scanning = true; mem.scanFound = [];
  go("scan");
  $("scan-list").replaceChildren();
  $("scan-progress").hidden = false; $("scan-stop").hidden = false;
  $("scan-status").className = "status"; $("scan-status").textContent = "Идёт проверка…";
}
function onScanEvent(ev) {
  if (ev.type === "scan_progress") $("scan-status").textContent = "Проверено файлов: " + ev.files + "\n" + ev.path;
  if (ev.type === "scan_found") { mem.scanFound.push(ev.finding); $("scan-list").append(findingItem(ev.finding, $("scan-list"), mem.scanFound)); }
  if (ev.type === "scan_done") {
    mem.scanning = false;
    const s = ev.summary, errs = s.errors || 0, partial = Boolean(s.error || s.stopped || errs);
    $("scan-progress").hidden = true; $("scan-stop").hidden = true;
    $("scan-status").className = "status " + (s.threats || s.error ? "bad" : s.suspicious || partial ? "warn" : "ok");
    const head = s.error ? "Проверка прервалась из-за ошибки: " + s.error + "."
      : s.stopped ? "Проверка остановлена через " + s.seconds + " с — проверены не все файлы."
      : "Готово за " + s.seconds + " с.";
    let line = head + " Проверено файлов: " + (s.files - errs) + ", угроз: " + s.threats + ", подозрительных: " + s.suspicious;
    if (errs) line += ", не удалось прочитать: " + errs;
    line += ".";
    if (errs && s.error_samples && s.error_samples.length) line += "\n" + s.error_samples.map((p) => p[0] + " — " + p[1]).join("\n");
    $("scan-status").textContent = line;
    if (!mem.scanFound.length) {
      if (partial) showState($("scan-list"), s.error ? "error" : "empty", "Угроз не найдено, но проверены не все файлы",
        s.error ? "Проверка прервалась из-за ошибки. Запустите её снова; если повторится — ошибка в строке состояния выше."
        : s.stopped ? "Проверку остановили до конца. Запустите её снова, чтобы проверить остальное."
        : "Часть файлов прочитать не удалось — их список в строке состояния выше.");
      else showState($("scan-list"), "empty", "Ничего подозрительного", "Все проверенные файлы выглядят нормально.");
    }
    refreshOverview();
  }
}

/* ---------- слежение ---------- */
async function setWatch(on) { const r = await api.watch_set(on); if (r && r.error) toast("Слежение не переключилось", r.error, "bad"); refreshOverview(); }
function renderWatch() {
  const box = $("watch-list");
  if (!mem.watchFound.length) showState(box, "empty", "Пока ничего", "Когда в наблюдаемой папке появится подозрительный файл, он окажется здесь.");
  else box.replaceChildren(...mem.watchFound.map((f) => findingItem(f, box, mem.watchFound)));
}

/* ---------- служба ---------- */
const SVC_STATE = { missing: "не установлена", running: "работает", stopped: "остановлена", start_pending: "запускается", stop_pending: "останавливается" };
async function loadService() {
  const box = $("sv-list"), st = $("sv-status");
  const r = await load(box, "Спрашиваю Windows о службе…", () => api.service());
  if (!r) return;
  const there = r.state !== "missing";
  const windowOld = !!r.window_old;
  const outdated = there && r.version && r.version !== r.ui_version && !windowOld;
  $("sv-install").textContent = there ? "Обновить службу…" : "Установить службу…";
  $("sv-install").className = "btn" + (!there || outdated ? " btn-primary" : "");
  $("sv-install").disabled = !r.installer || r.test;
  $("sv-remove").hidden = !there || r.test;
  $("sv-pick").hidden = r.test;
  if (!there) { st.className = "status warn"; st.textContent = "Служба не установлена. Сейчас слежение работает, только пока вы вошли в Windows и программа запущена." + (r.installer ? "" : "\nСборка с программой службы не найдена — выберите папку сборки (dist) кнопкой «Выбрать сборку…»."); }
  else if (r.connected) { st.className = "status " + (outdated ? "warn" : "ok"); st.textContent = "Служба работает с " + r.started + ". Проверено файлов: " + r.checked + "." + (r.errors ? " Не удалось прочитать: " + r.errors + "." : "") + (outdated ? "\nВерсия службы " + r.version + " отличается от версии окна " + r.ui_version + " — нажмите «Обновить службу…»." : "")
    + (windowOld ? "\nЭто окно (" + r.ui_version + ") старее службы (" + r.version + "). Служба в порядке. Закройте окно через значок у часов и откройте заново — запустится новая версия." : "");
    if (windowOld) st.className = "status warn"; }
  else if (r.state === "running") { st.className = "status warn"; st.textContent = "Служба запущена, но окно с ней ещё не связалось." + (r.error ? "\n" + r.error : " Нажмите «Обновить» через несколько секунд."); }
  else { st.className = "status bad"; st.textContent = "Служба установлена, но сейчас " + (SVC_STATE[r.state] || r.state) + ". Причина сбоя — в журнале Windows «Приложение»."; }
  const s = r.sensors || {};
  const rows = [["Состояние", SVC_STATE[r.state] || r.state, r.state === "running" ? "ok" : there ? "bad" : "mute"]];
  if (there) rows.push(["Версия", r.version || "неизвестна", outdated ? "warn" : "mute"]);
  if (r.connected) rows.push(
    ["Новые файлы", r.watch ? s.files : "слежение выключено", !r.watch ? "warn" : String(s.files).startsWith("следит") ? "ok" : "bad"],
    ["Запуски программ", s.runs, s.runs === "работает" ? "ok" : "warn"],
    ["Скрипты PowerShell", s.scripts, s.scripts === "работает" ? "ok" : "warn"],
    ["Автозагрузка", s.autoruns || "эта версия службы за ней не следит — обновите службу", String(s.autoruns).startsWith("работает") ? "ok" : "warn"],
    ["Связь с окном", s.channel, s.channel === "работает" ? "ok" : "warn"]);
  const b = r.bundle;
  if (b && !r.test) rows.push(["Сборка для установки", b.found ? b.path + (b.version ? " — " + b.version : "") + (b.problem ? "\n" + b.problem : "")
    : "не найдена — выберите папку сборки (dist) кнопкой «Выбрать сборку…»", b.found && !b.problem ? "mute" : "warn"]);
  if (r.root) rows.push(["Папка данных", r.root + " — писать в неё могут только система и администраторы", "mute"]);
  box.replaceChildren(...rows.map(([label, value, tone]) => item({ badge: [label, tone], title: value || "—" })));
}
async function setupService(action) {
  const install = action === "install";
  const ok = await confirmBox(install ? "Установить службу Windows?" : "Удалить службу Windows?", install
    ? "Будут изменены настройки Windows (нужны права администратора):\n\n1. Программа службы скопируется в папку Program Files\\AI Antivirus.\n2. В Windows появится служба «AI Antivirus»: она запускается вместе с компьютером и работает от имени системы.\n3. Для её журнала и баз создаётся защищённая папка (на диске D, если он есть).\n\nСлужба только наблюдает и записывает: файлы не удаляет и не перемещает, Защитник Windows не трогает. Удалить её можно кнопкой «Удалить службу…»."
    : "Служба будет остановлена и удалена из Windows вместе с папкой программы в Program Files. Журнал и базы службы останутся на месте.\n\nСлежение продолжит сама программа — только пока вы вошли в Windows и она запущена.",
    install ? "Установить" : "Удалить", !install);
  if (!ok) return;
  const out = $("sv-result");
  out.hidden = false; out.className = "status";
  out.textContent = "Подтвердите запрос Windows. " + (install ? "Установка занимает до минуты" : "Удаление занимает несколько секунд") + " — итог появится здесь.";
  const r = await busy($(install ? "sv-install" : "sv-remove"), "Жду Windows…", () => api.service_setup(action));
  if (!r.started) { out.className = "status warn"; out.textContent = "Ничего не изменено: " + (r.error || "запуск отменён") + "."; return; }
  out.className = "status " + (r.ok ? "ok" : "bad");
  out.textContent = (r.ok ? (install ? "Служба установлена." : "Служба удалена.") : "Не получилось.") + (r.lines.length ? "\n" + r.lines.join("\n") : "");
  for (let i = 0; i < 6; i++) { await new Promise((res) => setTimeout(res, 2000)); if (location.hash === "#service") await loadService(); }
  refreshOverview();
}

async function pickBundle() {
  const r = await busy($("sv-pick"), "Жду выбора…", () => api.bundle_pick());
  if (r && r.error) toast("Сборка не выбрана", r.error, "bad");
  if (r && r.picked) loadService();
}

/* ---------- автозагрузка ---------- */
async function checkAutoruns() {
  const r = await load($("ar-list"), "Читаю автозагрузку и задачи…", () => api.autoruns());
  if (r) { mem.autoruns = r; renderAutoruns(); }
}
function renderAutoruns() {
  const r = mem.autoruns, box = $("ar-list"), st = $("ar-status");
  loadRemoved();
  if (!r) { showState(box, "empty", "Список ещё не прочитан", "Нажмите «Проверить сейчас»."); return; }
  const changes = r.rows.filter((x) => x.status !== "same").length;
  if (!r.has_baseline) { st.className = "status warn"; st.textContent = "Эталона ещё нет. Найдено записей: " + r.rows.length + ". Просмотрите список и нажмите «Принять как эталон»."; }
  else if (changes) { st.className = "status bad"; st.textContent = "Изменений относительно эталона: " + changes + ". Всего записей: " + r.rows.length + "."; }
  else { st.className = "status ok"; st.textContent = "Изменений нет. Всего записей: " + r.rows.length + "."; }
  const all = $("ar-all").checked || !r.has_baseline;
  const rows = r.rows.filter((x) => all || x.status !== "same" || x.score >= 3);
  if (!rows.length) { showState(box, "empty", "Всё как в эталоне", "Новых и изменённых записей нет. Полный список — галочкой «Показать все записи»."); return; }
  box.replaceChildren(...rows.map((x) => {
    const badge = r.has_baseline ? STATUS[x.status] : ["Запись", "mute"];
    const f = { kind: "запись автозагрузки", path: x.key, text: x.value, reasons: x.reasons, level: x.score >= 3 ? "suspicious" : "clean" };
    return item({ badge: x.status === "same" && x.score >= 3 ? ["Подозрительно", "warn"] : badge, title: x.key, sub: x.value || "(пустая команда)",
      why: x.reasons.join("; "), actions: [{ label: "Объяснить", run: () => explain(f) }].concat(x.status === "removed" ? [] : [
        { label: "Убрать из автозагрузки…", run: async (btn) => { if (await autorunOff(f, btn)) checkAutoruns(); } }]) });
  }));
}

/* ---------- процессы ---------- */
async function checkProcs() {
  const r = await load($("pr-list"), "Читаю процессы и проверяю подписи…", () => api.processes());
  if (r) { mem.procs = r.rows; renderProcs(); }
}
function renderProcs() {
  const box = $("pr-list"), st = $("pr-status"), rows = mem.procs;
  if (!rows) { showState(box, "empty", "Список ещё не прочитан", "Нажмите «Обновить список»."); return; }
  const bad = rows.filter((x) => x.level !== "clean").length, online = rows.filter((x) => x.remote.length).length;
  st.className = "status " + (bad ? "bad" : "ok");
  st.textContent = "Процессов: " + rows.length + ", подозрительных: " + bad + ", с соединениями в сеть: " + online + ". Системные процессы без доступа не показаны.";
  const shown = rows.filter((x) => $("pr-all").checked || x.level !== "clean" || (x.remote.length && x.reasons.length));
  if (!shown.length) { showState(box, "empty", "Подозрительных процессов нет", "Полный список — галочкой «Показать все процессы»."); return; }
  box.replaceChildren(...shown.map((x) => {
    let net = x.remote.length ? x.remote.length + " соед.: " + x.remote.slice(0, 2).join(", ") : "без соединений";
    if (x.listen.length) net += " · слушает " + x.listen.slice(0, 4).join(", ");
    return item({ badge: LEVEL[x.level], title: x.name + " (" + x.pid + ") — " + net, sub: x.path, why: x.reasons.join("; "), actions: [
      { label: "Объяснить", run: () => explain(x) },
      { label: "Завершить…", cls: "btn-danger", run: async () => {
        if (!await confirmBox("Завершить процесс?", x.name + " (номер " + x.pid + ")\n" + x.path + "\n\nНесохранённые данные этой программы пропадут.", "Завершить", true)) return;
        const r = await api.kill(x.pid, x.path);
        if (r.error) toast("Не удалось завершить", r.error, "bad"); else toast("Процесс завершён", x.name);
        checkProcs();
      } }].concat(x.level === "clean" || x.windows ? [] : [ /* признак настоящей папки Windows даёт сервер (P2-1) */
      { label: "Завершить и в карантин…", cls: "btn-danger", run: async (btn) => {
        /* согласие — по свежей проверке файла: карантин сверит именно этот отпечаток (рецензия 0.2.7, P2 №6) */
        const card = await busy(btn, "Проверяю файл…", () => api.file_card(x.path));
        if (!card) return;
        if (card.error) { toast("Файл не проверен", card.error, "bad"); return; }
        if (!await confirmBox("Завершить и убрать в карантин?", x.name + " (номер " + x.pid + ")\n" + x.path + "\n" + cardText(card) + "\n\nВсе запущенные копии этой программы будут завершены, несохранённые данные в ней пропадут. Её файл перенесётся в карантин — вернуть его можно на странице «Карантин».", "Завершить и убрать", true)) return;
        const r = await busy(btn, "Убираю…", () => api.kill_quarantine(x.pid, x.path, x.reasons, card.sha256));
        if (r.error) toast("Не получилось", r.error, "bad"); else toast("Программа остановлена, файл в карантине", x.path);
        checkProcs(); refreshOverview();
      } }]) });
  }));
}

/* ---------- события ---------- */
async function checkEvents() {
  const r = await load($("ev-list"), "Читаю журналы Windows…", () => api.events(24));
  if (!r) return;
  const bad = r.rows.filter((x) => x.level === "threat").length, failed = r.failed || 0, read = r.read ?? 2;
  $("ev-status").className = "status " + (bad ? "bad" : r.rows.length || failed ? "warn" : "ok");
  $("ev-status").textContent = (read ? "Подозрительных событий за сутки: " + r.rows.length + ", из них угроз: " + bad + "."
    : "Журналы Windows не прочитаны — проверить события не удалось.") + "\n" + r.notes.join("\n");
  if (!r.rows.length) {
    if (!read) showState($("ev-list"), "error", "Журналы не прочитаны", "Ни один журнал прочитать не удалось — причины в строке состояния выше. Это не значит, что всё спокойно.");
    else if (failed) showState($("ev-list"), "empty", "В прочитанном журнале подозрительного нет", "Один журнал прочитать не удалось — причина в строке состояния выше, его события не проверены.");
    else showState($("ev-list"), "empty", "Подозрительных событий нет", "За последние сутки журналы выглядят спокойно.");
    return;
  }
  $("ev-list").replaceChildren(...r.rows.map((x) => item({
    badge: LEVEL[x.level], title: x.when + " · " + x.source + (x.count > 1 ? " (×" + x.count + ")" : ""),
    sub: x.text.replace(/\s+/g, " ").slice(0, 300), why: x.reasons.join("; "), actions: [{ label: "Объяснить", run: () => explain(x) }] })));
}
async function enableLogging() {
  const ok = await confirmBox("Включить полную запись событий?",
    "Будут изменены настройки Windows (нужны права администратора):\n\n1. Windows начнёт записывать текст всех скриптов PowerShell.\n2. Включится аудит запуска программ вместе с командной строкой.\n3. Ваша учётная запись получит право читать журнал безопасности (после выхода из системы и входа).\n\nВ журнал попадут и ваши команды целиком — вместе с паролями и ключами, если вы вводите их в командной строке.", "Включить", true);
  if (!ok) return;
  const r = await api.enable_logging();
  if (r.ok) toast("Полная запись включена", "Для учётной записи " + r.account + ". Выйдите из системы и войдите снова, затем проверьте журналы.");
  else toast("Полная запись не включена", r.error || "Служба не ответила.", "bad");
}

/* ---------- карантин, исключения, базы, журнал ---------- */
async function renderQuarantine() {
  const box = $("q-list");
  const r = await load(box, "Читаю карантин…", () => api.quarantine_list());
  if (!r) return;
  if (!r.rows.length) { showState(box, "empty", "Карантин пуст", "Сюда попадают файлы, которые вы обезвредили."); return; }
  box.replaceChildren(...r.rows.map((m) => item({ badge: ["Обезврежен", "mute"], title: baseName(m.original), sub: m.original + " · " + m.time, why: m.reasons.join("; "), actions: [
    { label: "Вернуть на место", cls: "btn-primary", run: async (btn) => {
      const x = await busy(btn, "Возвращаю…", () => api.restore(m.id));
      if (x.error) toast("Не удалось вернуть", x.error, "bad"); else toast("Файл возвращён", x.path);
      renderQuarantine(); refreshOverview();
    } },
    { label: "Удалить навсегда…", cls: "btn-danger", run: async () => {
      if (!await confirmBox("Удалить навсегда?", baseName(m.original) + "\n\nВернуть этот файл будет нельзя.", "Удалить", true)) return;
      await api.delete_forever(m.id); renderQuarantine(); refreshOverview();
    } }] })));
}
function renderExclusions(r) {
  const box = $("ex-list");
  if (r.error) toast("Список исключений не изменён", r.error, "bad");
  $("ex-sync").hidden = !r.missing;
  $("ex-status").className = "status " + (r.missing ? "warn" : "");
  $("ex-status").textContent = r.missing
    ? "Служба не знает о ваших исключениях: " + r.missing + ". Пока они не переданы, она будет сообщать об этих файлах. Передача требует подтверждения Windows."
    : r.service ? "Список общий со службой. Добавление требует подтверждения Windows: так посторонняя программа не спрячет себя от службы." : "";
  const rows = r.paths.map((v) => ["Папка или файл", "path", v]).concat(r.hashes.map((v) => ["Файл по хэшу", "hash", v]));
  if (!rows.length) { showState(box, "empty", "Исключений нет", "Добавьте папку, которой доверяете, или нажмите «Доверять» у находки."); return; }
  box.replaceChildren(...rows.map(([label, kind, value]) => item({ badge: [label, "mute"], title: value, actions: [
    { label: "Убрать", run: async () => renderExclusions(await api.exclusion_remove(kind, value)) }] })));
}
async function loadExclusions() { const r = await load($("ex-list"), "Читаю список…", () => api.exclusions()); if (r) renderExclusions(r); }
async function loadBases() {
  const r = await load($("bs-list"), "Читаю сведения о базах…", () => api.bases());
  if (r) renderBases(r.text);
  if (basesPoll) return;
  // долгую загрузку могла начать служба сама или прошлое открытие окна: показываем её ход и здесь
  const p = await basesProgress();
  if (p && p.updating && p.stage && !basesPoll) {
    $("bs-status").className = "status";
    $("bs-status").textContent = "Идёт загрузка полной базы хэшей. Окно можно закрыть: она продолжится.";
    startBasesPoll(() => { $("bs-status").textContent = "Загрузка завершена."; loadBases(); refreshOverview(); });
  }
}
/* Ход долгой загрузки: доля известна — полоса с процентами, нет — бегущая полоса и что именно сейчас делается. */
let basesPoll = 0;
async function basesProgress() { try { return await api.bases_progress(); } catch (e) { return null; } }
function basesProgressText(p) {
  const mb = (n) => Math.round(n / 1048576);
  if (p.stage === "unpack") return "Распаковываю и проверяю выгрузку…";
  if (p.stage === "index") return "Собираю базу хэшей…";
  if (p.total > 0) return "Скачано " + mb(p.done) + " из " + mb(p.total) + " МБ — " + Math.min(100, Math.floor(p.done * 100 / p.total)) + " %";
  return p.done > 0 ? "Скачано " + mb(p.done) + " МБ" : "Соединяюсь с сервером abuse.ch…";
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
  $("bs-status").textContent = full ? "Скачиваю полную базу хэшей. Сервер медленный: до 25 минут, окно можно закрыть." : "Скачиваю и собираю базы. Это занимает до минуты…";
  stopBasesPoll();
  if (full) startBasesPoll();
  let r;
  try { r = await busy(btn, "Обновляю…", () => api.bases_update(full)); } finally { stopBasesPoll(); }
  if (!r) return;
  $("bs-status").textContent = r.note; renderBases(r.text); refreshOverview();
}
async function loadLog() {
  const box = $("log-list");
  const r = await load(box, "Читаю журнал…", () => api.log_tail());
  if (!r) return;
  if (!r.lines.length) { box.replaceChildren(h("p", null, "Журнал пуст.")); return; }
  box.replaceChildren(...r.lines.map((x) => h("p", null, x.time + "  ", h("b", null, x.event), "  " + x.rest)));
}

/* ---------- навигация и тема ---------- */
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
  $("theme-btn").textContent = theme === "dark" ? "Светлая тема" : "Тёмная тема";
  if (save && api) api.set_theme(theme);
}

async function poll() {
  try {
    for (const ev of await api.poll()) {
      if (ev.type.startsWith("scan_")) onScanEvent(ev);
      else if (ev.type === "watch_found") {
        mem.watchFound.unshift(ev.finding); renderWatch(); refreshOverview();
        const lv = LEVEL[ev.finding.level] || LEVEL.suspicious, ai = ev.finding.ai;
        toast(lv[0] + ": " + baseName(ev.finding.path), ev.finding.reasons.join("; ") + (ai ? ". ИИ: " + ai.verdict + ", риск " + ai.risk + " из 10." : ""), ai && ai.verdict === "вредоносно" ? "bad" : lv[1]);
      } else if (ev.type === "nav") go(ev.page);
      else if (ev.type === "quick") startScan("quick");
      else if (ev.type === "overview") refreshOverview();
      else if (ev.type === "toast") toast(ev.title, ev.text, ev.tone);
    }
  } catch (e) { /* окно закрывается или ядро занято: следующий опрос повторит */ }
  setTimeout(poll, 700);
}

function start(bridge) {
  api = bridge;
  for (const b of document.querySelectorAll("[data-act]")) b.addEventListener("click", () => startScan({ quick: "quick", "scan-folder": "folder", "scan-file": "file" }[b.dataset.act]));
  $("scan-stop").addEventListener("click", () => api.scan_stop());
  for (const id of ["sw-watch", "sw-watch-home"]) $(id).addEventListener("change", (e) => setWatch(e.target.checked));
  $("sw-auto").addEventListener("change", async (e) => { const r = await api.autostart_set(e.target.checked); e.target.checked = r.autostart; if (r.error) toast("Автозапуск", r.error, "bad"); });
  $("sw-triage").addEventListener("change", async (e) => { await api.triage_set(e.target.checked); refreshOverview(); });
  $("ar-check").addEventListener("click", checkAutoruns);
  $("ar-all").addEventListener("change", renderAutoruns);
  $("ar-accept").addEventListener("click", async () => {
    if (!mem.autoruns) { toast("Эталон", "Сначала нажмите «Проверить сейчас»."); return; }
    if (!await confirmBox("Принять как эталон?", "Текущее состояние (" + mem.autoruns.rows.length + " записей) будет считаться нормальным. Дальше программа сообщит только о новом и изменённом.", "Принять")) return;
    await api.accept_baseline(); checkAutoruns();
  });
  $("pr-check").addEventListener("click", checkProcs);
  $("pr-all").addEventListener("change", renderProcs);
  $("ev-check").addEventListener("click", checkEvents);
  $("ev-enable").addEventListener("click", enableLogging);
  $("ex-dir").addEventListener("click", async () => renderExclusions(await api.exclusion_pick("dir")));
  $("ex-file").addEventListener("click", async () => renderExclusions(await api.exclusion_pick("file")));
  $("ex-sync").addEventListener("click", async (e) => renderExclusions(await busy(e.currentTarget, "Жду подтверждения Windows…", () => api.exclusions_sync())));
  $("inc-all").addEventListener("change", loadIncidents);
  $("bs-update").addEventListener("click", (e) => updateBases(e.currentTarget, false));
  $("bs-full").addEventListener("click", (e) => updateBases(e.currentTarget, true));
  $("log-refresh").addEventListener("click", loadLog);
  $("sv-install").addEventListener("click", () => setupService("install"));
  $("sv-remove").addEventListener("click", () => setupService("remove"));
  $("sv-pick").addEventListener("click", pickBundle);
  $("sv-refresh").addEventListener("click", loadService);
  $("inc-refresh").addEventListener("click", loadIncidents);
  $("inc-more").addEventListener("click", () => loadIncidents(null, true));
  $("inc-back").addEventListener("click", loadIncidents);
  $("theme-btn").addEventListener("click", () => setTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark", true));
  window.addEventListener("hashchange", route);
  emptyFindings($("scan-list")); showState($("ev-list"), "empty", "Журналы ещё не проверены", "Нажмите «Проверить за сутки».");
  refreshOverview().then(route);
  poll();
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

const BOOT_TEXT = {
  connecting: ["Подключение к ядру программы…", "Действия станут доступны, когда окно свяжется с ядром.", false],
  slow: ["Ядро программы не ответило за 5 секунд", "Действия недоступны, пока окно не свяжется с ядром. Окно продолжает ждать; можно повторить подключение.", true],
  "no-core": ["Ядро программы не подключено", "Эта страница работает только внутри программы AI Antivirus. Демо на выдуманных данных открывается по адресу index.html?demo.", true],
  "demo-failed": ["Демо не загрузилось", "Не найден файл mock.js рядом со страницей.", false],
};

const domBoot = {
  start(bridge, backend) {
    document.documentElement.dataset.backend = backend;
    $("boot").hidden = true;
    $("app").inert = false;
    $("demo-banner").hidden = backend !== "demo";
    start(bridge);
  },
  waiting(kind) {
    const [title, text, retry] = BOOT_TEXT[kind];
    $("boot").hidden = false;
    $("boot-title").textContent = title;
    $("boot-text").textContent = text;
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
