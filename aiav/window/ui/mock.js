"use strict";
/* Демонстрационные данные. Рабочая страница этот файл не подключает: его загружает только явная точка входа
   index.html?demo в обычном браузере, и окно тогда показывает плашку «Демо» (FR-08). */
(function () {
  const wait = (ms, v) => new Promise((r) => setTimeout(() => r(v), ms));
  const queue = [];
  const st = { service: false, watch: true, autostart: false, theme: localStorage.getItem("aiav-theme") || "dark",
    paths: ["c:\\dev"], hashes: [], quarantine: [{ id: "20261203-041500-275a021bbf", original: "C:\\Users\\demo\\Downloads\\crack_setup.exe", time: "2026-12-03 04:15:00", reasons: ["YARA: SUSP_Packed_Installer", "нет цифровой подписи"] }] };
  const findings = [
    { level: "threat", path: "C:\\Users\\demo\\Downloads\\invoice_2026.pdf.exe", sha256: "ab".repeat(32), reasons: ["двойное расширение: программа выдаёт себя за документ", "упакован или зашифрован (высокая энтропия)"] },
    { level: "suspicious", path: "C:\\Users\\demo\\AppData\\Local\\Temp\\очень-длинное-имя-файла-обновления-драйвера-видеокарты-от-неизвестного-издателя-v2.1.0.ps1", sha256: "cd".repeat(32), reasons: ["загрузка из сети", "выполнение загруженного кода"] },
  ];
  /* язык демо: выбор хранится в браузере; «авто» — по языку браузера (русский, белорусский, украинский, казахский — русский) */
  const langOf = (setting) => setting === "ru" || setting === "en" ? setting : /^(ru|be|uk|kk)/i.test(navigator.language || "") ? "ru" : "en";
  const langSetting = () => localStorage.getItem("aiav-lang") || "auto";
  const ex = () => ({ paths: st.paths.slice(), hashes: st.hashes.slice(), service: st.service, missing: 0 });
  window.mockApi = {
    overview: () => wait(150, { version: "0.2.1 beta · демо", watch: st.watch, service: st.service, service_state: st.service ? "running" : "missing", service_sensors: st.service ? [5, 5] : [0, 0], service_outdated: false, triage: st.triage !== false, triage_can: true, respond: st.respond || "ask", respond_choose: false, quiet_today: 2, autostart: st.autostart, theme: st.theme, lang: langOf(langSetting()), lang_setting: langSetting(), rules: 5081, hashes: 1506,
      bases_date: "03.12.2026", quarantine: st.quarantine.length, today: 2, last_scan: { time: "03.12 06:10", files: 1843, threats: 1, suspicious: 1 },
      recent: findings, watch_dirs: ["C:\\Users\\demo\\Downloads", "C:\\Users\\demo\\Desktop", "C:\\Users\\demo\\AppData\\Local\\Temp"] }),
    scan: () => { let n = 0; const t = setInterval(() => { n += 240; queue.push({ type: "scan_progress", files: n, path: "C:\\Users\\demo\\Downloads\\file" + n + ".exe" });
      if (n === 480) queue.push({ type: "scan_found", finding: findings[0] });
      if (n >= 1200) { clearInterval(t); queue.push({ type: "scan_found", finding: findings[1] }, { type: "scan_done", summary: { files: n, threats: 1, suspicious: 1, seconds: 4.1, errors: 0, error_samples: [], stopped: false } }); } }, 600);
      return wait(50, { started: true }); },
    scan_stop: () => wait(10, {}),
    poll: () => wait(10, queue.splice(0)),
    watch_set: (on) => { st.watch = on; return wait(80, { watch: on }); },
    autostart_set: (on) => { st.autostart = on; return wait(80, { autostart: on }); },
    autoruns: () => wait(700, { has_baseline: true, rows: [
      { key: "Реестр HKCU\\Run\\Updater", value: "C:\\Users\\demo\\AppData\\Roaming\\updater\\run.exe /silent", status: "new", reasons: ["запуск из пользовательской папки"], score: 6 },
      { key: "Задача \\Microsoft\\Windows\\Defrag\\ScheduledDefrag", value: "%windir%\\system32\\defrag.exe -c -h -k", status: "changed", reasons: [], score: 0 },
      { key: "Реестр HKLM\\Run\\SecurityHealth", value: "%windir%\\system32\\SecurityHealthSystray.exe", status: "same", reasons: [], score: 0 }] }),
    accept_baseline: () => wait(100, { entries: 3 }),
    autorun_off: (f) => { (st.removed = st.removed || []).unshift({ id: "r" + Date.now(), key: f.path, value: String(f.text || "").split("\n")[0], time: "сейчас", reasons: f.reasons || [] }); return wait(300, { ok: true }); },
    autorun_removed: () => wait(100, { rows: (st.removed || []).slice(), warning: "" }),
    autorun_warning_clear: () => wait(50, { ok: true }),
    autorun_restore: (id) => { st.removed = (st.removed || []).filter((m) => m.id !== id); return wait(300, { ok: true }); },
    processes: () => wait(900, { rows: [
      { pid: 4412, name: "svc_helper.exe", path: "C:\\Users\\demo\\AppData\\Local\\Temp\\svc_helper.exe", level: "suspicious", score: 4, remote: ["185.220.101.4:443"], listen: [], reasons: ["нет цифровой подписи", "запущена из временной папки или из «Загрузок»", "без подписи и с соединениями в интернет"], kind: "запущенный процесс", text: "" },
      { pid: 912, name: "chrome.exe", path: "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", level: "clean", score: 0, remote: ["142.250.74.14:443", "140.82.112.26:443"], listen: [], reasons: [], kind: "запущенный процесс", text: "" }] }),
    kill: () => wait(200, { ok: true }),
    triage_set: (on) => { st.triage = !!on; return wait(50, { triage: st.triage }); },
    respond_set: (mode) => { st.respond = mode; return wait(50, { respond: mode }); },
    kill_quarantine: () => wait(600, { ok: true }),
    file_card: (path) => wait(300, { path, sha256: "cd".repeat(32), level: "suspicious", reasons: ["нет цифровой подписи"] }),
    events: () => wait(800, { notes: ["Скрипты PowerShell: прочитано записей 1158. Полная запись включена.", "Запуски программ: прочитано записей 3144."], rows: [
      { level: "threat", when: "2026-12-03 06:12:40", source: "Запуск программы", count: 1, path: "Запуск: powershell.exe", reasons: ["загрузка из сети", "выполнение загруженного кода", "скрытое окно"], text: "Командная строка: (демонстрационная запись о скрытом запуске с загрузкой кода из сети)" }] }),
    incident_hide: () => wait(50, { ok: true }),
    exclusions_sync: () => wait(300, ex()),
    incidents: () => wait(300, { closed: 3, rows: [
      { path: "C:\\Users\\demo\\Downloads\\invoice_2026.pdf.exe", first: "2026-12-03 06:12:41", last: "2026-12-03 06:14:02", count: 2, level: "threat", state: "файл на месте", sha256: "ab".repeat(32), reasons: ["двойное расширение: программа выдаёт себя за документ"] },
      { path: "C:\\Users\\demo\\AppData\\Local\\Temp\\svc_helper.exe", first: "2026-12-02 21:40:10", last: "2026-12-02 21:40:10", count: 1, level: "suspicious", state: "в карантине", sha256: "", reasons: ["нет цифровой подписи", "упакован или зашифрован (высокая энтропия)"] }] }),
    incident: () => wait(900, { nodes: [
      { time: "2026-12-03 06:12:30", kind: "file", title: "Файл появился в этой папке", text: "размер 482 304 байт" },
      { time: "2026-12-03 06:12:41", kind: "detect", title: "Антивирус заметил (слежение за папками)", text: "двойное расширение: программа выдаёт себя за документ" },
      { time: "2026-12-03 06:13:55", kind: "parent", title: "Его запустил: explorer.exe", text: "C:\\Windows\\explorer.exe" },
      { time: "2026-12-03 06:13:56", kind: "run", title: "Запуск: invoice_2026.pdf.exe", text: "\"C:\\Users\\demo\\Downloads\\invoice_2026.pdf.exe\"" },
      { time: "2026-12-03 06:20:00", kind: "autorun", title: "Сейчас прописан в автозагрузке", text: "Реестр HKCU\\Run\\Updater → C:\\Users\\demo\\Downloads\\invoice_2026.pdf.exe" },
      { time: "2026-12-03 06:20:00", kind: "live", title: "Сейчас работает (номер 4412)", text: "Соединения: 185.220.101.4:443" }] }),
    incident_story: () => wait(1800, { risk: 9, verdict: "вредоносно", action: "карантин", cached: false, explain: "Файл, замаскированный под PDF-счёт, скачан в «Загрузки» и через полторы минуты запущен двойным щелчком из Проводника. После запуска он прописал себя в автозагрузку и держит соединение с внешним адресом — это поведение программы удалённого управления. Под угрозой пароли браузера и файлы. Что сделать: завершить процесс 4412, отправить файл в карантин, убрать запись Updater из автозагрузки, сменить пароли с другого устройства." }),
    enable_logging: () => wait(100, { ok: true, account: "ПК\\Пользователь" }),
    quarantine_list: () => wait(200, { rows: st.quarantine.slice() }),
    quarantine_add: (f) => { st.quarantine.unshift({ id: "q" + Date.now(), original: f.path, time: "2026-12-03 06:30:00", reasons: f.reasons }); return wait(400, { ok: true }); },
    restore: (id) => { const m = st.quarantine.find((x) => x.id === id); st.quarantine = st.quarantine.filter((x) => x.id !== id); return wait(300, { path: m.original }); },
    delete_forever: (id) => { st.quarantine = st.quarantine.filter((x) => x.id !== id); return wait(100, { ok: true }); },
    exclusions: () => wait(100, ex()),
    exclusion_pick: () => { st.paths.push("d:\\projects\\tools"); return wait(100, ex()); },
    exclusion_add: (f) => { st.hashes.push(f.sha256 || f.path); return wait(100, ex()); },
    exclusion_remove: (kind, v) => { st.paths = st.paths.filter((x) => x !== v); st.hashes = st.hashes.filter((x) => x !== v); return wait(100, ex()); },
    bases: () => wait(200, { text: "Правила YARA: 5081 (обновлены 03.12.2026).\nХэш-база: 1506 известных вредоносных файлов.\nСвои списки: хэши можно класть файлами .txt в папку D:\\ai-antivirus-data\\hashes." }),
    bases_progress: () => {
      const ms = st.full ? Date.now() - st.full : -1, total = 912 * 1048576;
      if (ms < 0) return wait(50, { stage: "", done: 0, total: 0, updating: false });
      if (ms < 1500) return wait(50, { stage: "full", done: 0, total: 0, updating: true });
      if (ms < 9500) return wait(50, { stage: "full", done: Math.floor(total * (ms - 1500) / 8000), total, updating: true });
      return wait(50, { stage: ms < 11000 ? "unpack" : "index", done: 0, total: 0, updating: true });
    },
    bases_update: (full) => { if (full) st.full = Date.now(); return wait(full ? 12000 : 1500, { note: "Правила YARA скачаны. Свежие хэши MalwareBazaar скачаны: новых 12.", text: "Правила YARA: 5081 (обновлены 03.12.2026).\nХэш-база: 1518 известных вредоносных файлов." }).then((x) => { st.full = 0; return x; }); },
    explain: () => wait(1800, { risk: 9, verdict: "вредоносно", action: "карантин", cached: false, explain: "Файл выдаёт себя за PDF-документ, но на самом деле это программа. Она упакована так, чтобы скрыть содержимое от проверки. Такой приём типичен для вложений из мошеннических писем: после запуска программа может украсть пароли или зашифровать файлы." }),
    log_tail: () => wait(200, { lines: [
      { time: "2026-12-03 06:12:41", event: "detect", rest: "{\"source\": \"watch\", \"path\": \"C:\\\\Users\\\\demo\\\\Downloads\\\\invoice_2026.pdf.exe\", \"level\": \"threat\"}" },
      { time: "2026-12-03 06:10:02", event: "scan", rest: "{\"files\": 1843, \"threats\": 1, \"suspicious\": 1, \"seconds\": 38.2}" }] }),
    service: () => wait(300, st.service
      ? { state: "running", connected: true, installer: true, bundle: { path: "D:\ai-antivirus-build\dist", found: true, version: "0.2.1 beta", problem: "" }, ui_version: "0.2.1 beta", version: "0.2.1 beta", error: "", watch: st.watch, started: "2026-12-03 07:40:12", checked: 318, test: false,
          sensors: { files: "следит за папками: 9", runs: "работает", scripts: "работает", autoruns: "работает, записей: 214", channel: "работает" }, root: "D:\\ai-antivirus-service" }
      : { state: "missing", connected: false, installer: true, bundle: { path: "D:\ai-antivirus-build\dist", found: true, version: "0.2.1 beta", problem: "" }, ui_version: "0.2.1 beta", version: "", error: "", watch: false, sensors: {}, root: "", started: "", checked: 0, test: false }),
    bundle_pick: () => wait(200, { picked: true, error: null }),
    service_setup: (a) => { st.service = a !== "remove"; return wait(1500, { started: true, ok: true, lines: st.service
      ? ["Программа службы скопирована в C:\\Program Files\\AI Antivirus.", "Служба «AI Antivirus» зарегистрирована: запускается вместе с Windows, после сбоя перезапускается.", "Служба запущена."]
      : ["Служба «AI Antivirus» удалена из Windows."] }); },
    update_info: () => wait(10, { state: "none", version: "", notes: {}, error: "", current: "0.2.1 beta", ready: false, download: { stage: "idle", done: 0, total: 0, error: "" } }),
    update_download: () => wait(10, { started: false, error: "" }),
    update_install: () => wait(10, { started: false, error: "" }),
    get_lang: () => wait(10, langOf(langSetting())),
    set_lang: (v) => { localStorage.setItem("aiav-lang", v); return wait(10, { lang: langOf(v), lang_setting: v }); },
    set_theme: (t) => { st.theme = t; localStorage.setItem("aiav-theme", t); return wait(10, {}); },
  };
})();
