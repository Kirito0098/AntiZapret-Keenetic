(function () {
  "use strict";
  const { parseProfile, prepareOvpn, stripAsc, buildWithBackup, UserError } = AZKeenetic;
  const $ = (id) => document.getElementById(id);
  const state = { profile: null, profileText: "", backup: null, backupText: "", configText: "", output: "" };

  const message = (e) => (e instanceof UserError ? e.message : `Не удалось обработать файл: ${e.message}`);
  const fillList = (ul, items) =>
    ul.replaceChildren(...items.map((t) => Object.assign(document.createElement("li"), { textContent: t })));

  function setStatus(el, text, bad) {
    el.textContent = text;
    el.classList.toggle("error", !!bad);
  }

  $("profile").addEventListener("change", async (ev) => {
    const file = ev.target.files[0];
    if (!file) return;
    state.profile = null;
    try {
      state.profileText = await file.text();
      state.profile = parseProfile(state.profileText);
      setStatus($("profileStatus"), `${file.name}: ${state.profile.type === "openvpn" ? "OpenVPN" : "WireGuard / AmneziaWG"}`);
    } catch (e) {
      setStatus($("profileStatus"), message(e), true);
    }
    refresh();
  });

  $("backup").addEventListener("change", async (ev) => {
    const file = ev.target.files[0];
    if (!file) return;
    state.backup = null;
    try {
      state.backupText = await file.text();
      const p = parseProfile(state.backupText);
      if (p.type !== "openvpn") throw new UserError("Для запасного VPN нужен файл .ovpn.");
      state.backup = p;
      setStatus($("backupStatus"), `${file.name}: OpenVPN`);
    } catch (e) {
      setStatus($("backupStatus"), message(e), true);
    }
    refresh();
  });

  $("useBackup").addEventListener("change", refresh);

  const wantsBackup = () => $("useBackup").checked;

  function refresh() {
    const wg = state.profile?.type === "wireguard";
    const backup = wantsBackup();
    $("wgHelp").hidden = !wg;
    $("oldFw").hidden = !state.profile?.asc?.command;
    $("backupFile").hidden = !backup;
    $("ovpnHelp").hidden = state.profile?.type !== "openvpn";
    $("backupHelp").hidden = !(backup && state.backup);
    $("backupUse").hidden = !backup;
    $("switches").hidden = !state.profile;
    resetIfaces();
    render();
  }

  $("config").addEventListener("change", async (ev) => {
    const file = ev.target.files[0];
    if (!file) return;
    try {
      state.configText = await file.text();
      setStatus($("configStatus"), file.name);
    } catch (e) {
      state.configText = "";
      setStatus($("configStatus"), message(e), true);
    }
    resetIfaces();
    render();
  });

  // Иначе повторно скачанный файл с тем же именем браузер не перечитает.
  for (const id of ["profile", "backup", "config"]) $(id).addEventListener("click", (ev) => (ev.target.value = ""));

  const selects = { main: "iface", backup: "backupIface" };
  for (const id of Object.values(selects)) $(id).addEventListener("change", render);
  $("ipv6").addEventListener("change", render);

  refresh(); // после перезагрузки страницы браузер может сохранить галочку

  function resetIfaces() {
    for (const id of Object.values(selects)) {
      $(id).replaceChildren();
      $(`${id}Row`).hidden = true;
    }
  }

  function render() {
    state.output = "";
    const backup = wantsBackup();
    const ready = state.profile && state.configText && (!backup || state.backup);
    $("result").hidden = !ready;
    if (!ready) return;
    let r;
    try {
      if (backup && state.backupText === state.profileText) throw new UserError("Основной и запасной профиль одинаковые. Выберите разные файлы.");
      r = buildWithBackup(state.configText, state.profile, backup ? state.backup : null, {
        iface: $("iface").value,
        backupIface: $("backupIface").value,
        disableIpv6: $("ipv6").checked,
      });
    } catch (e) {
      if (e.choices) {
        const id = selects[e.role];
        $(id).replaceChildren(
          new Option("Выберите…", ""),
          ...e.choices.map((c) => new Option(c.label ? `${c.label} (${c.name})` : c.name, c.name))
        );
        $(`${id}Row`).hidden = false;
      }
      $("error").textContent = message(e);
      $("error").hidden = false;
      $("ok").hidden = true;
      return;
    }
    $("error").hidden = true;
    $("ok").hidden = false;
    state.output = r.text;
    fillList($("notes"), r.changed ? r.notes : ["Всё уже настроено, менять нечего."]);
    fillList($("warnings"), r.warnings);
    $("warnBox").hidden = !r.warnings.length;
    $("diffTitle").textContent = `Изменения: добавлено строк — ${r.added.length}, убрано — ${r.removed.length}`;
    $("diff").textContent = [...r.removed.map((l) => `- ${l}`), ...r.added.map((l) => `+ ${l}`)].join("\n");
    $("download").disabled = !r.changed;
  }

  function save(text, name) {
    const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
    Object.assign(document.createElement("a"), { href: url, download: name }).click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  $("download").addEventListener("click", () => save(state.output, "startup-config-antizapret.txt"));
  $("oldConf").addEventListener("click", () => save(stripAsc(state.profileText), "antizapret-keenetic.conf"));

  $("copyOvpn").addEventListener("click", (ev) => copyProfile(ev.currentTarget, state.profileText));
  $("copyBackup").addEventListener("click", (ev) => copyProfile(ev.currentTarget, state.backupText));

  async function copyProfile(btn, text) {
    const label = "Скопировать подготовленный профиль";
    try {
      await navigator.clipboard.writeText(prepareOvpn(text));
      btn.textContent = "Скопировано";
    } catch {
      btn.textContent = "Браузер запретил копирование";
    }
    setTimeout(() => (btn.textContent = label), 2000);
  }
})();
