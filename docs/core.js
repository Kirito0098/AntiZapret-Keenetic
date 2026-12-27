/* Обработка файлов. Без DOM и сети: используется и страницей, и тестами. */
(function (root) {
  "use strict";

  const DNS = ["1.1.1.1", "8.8.8.8"];
  // Через них роутер узнаёт адрес самого VPN-сервера, пока VPN ещё не поднялся.
  const BOOTSTRAP_DNS = ["77.88.8.8", "9.9.9.9", "94.140.14.14"];
  const VPN_IFACE = /^(Wireguard|OpenVPN|SSTP|IKE|Proxy|OpkgTun|ZeroTier)/i;

  // Имена, которые страница советует дать подключениям OpenVPN: сам профиль в startup-config не хранится.
  const OVPN_NAMES = { main: "AZ-main", backup: "AZ-backup" };

  class UserError extends Error {}

  const ipToInt = (ip) => {
    const p = String(ip).split(".");
    if (p.length !== 4 || p.some((x) => !/^\d{1,3}$/.test(x) || +x > 255)) return null;
    return p.reduce((n, x) => n * 256 + +x, 0);
  };
  const intToIp = (n) => [24, 16, 8, 0].map((s) => Math.floor(n / 2 ** s) % 256).join(".");
  const prefixToMask = (len) => intToIp(2 ** 32 - 2 ** (32 - len));

  function parseCidr(text) {
    const m = String(text).trim().match(/^([\d.]+)(?:\/(\d{1,2}))?$/);
    const ip = m && ipToInt(m[1]);
    const len = m && m[2] !== undefined ? +m[2] : 32;
    if (!m || ip === null || len > 32) return null;
    const size = 2 ** (32 - len);
    return { net: intToIp(Math.floor(ip / size) * size), mask: prefixToMask(len), len };
  }

  const contains = (cidr, ip) => {
    const size = 2 ** (32 - cidr.len);
    return Math.floor(ipToInt(ip) / size) * size === ipToInt(cidr.net);
  };

  /** «1.2.3.4», «1.2.3.0 255.255.255.0» и «1.2.3.0/24» приводятся к одному ключу. */
  function netKey(net, mask) {
    const slash = `${net}${mask && mask.startsWith("/") ? mask : ""}`;
    if (mask && !mask.startsWith("/")) return `${net} ${mask}`;
    const c = parseCidr(slash);
    return c ? `${c.net} ${c.mask}` : slash;
  }

  function parseProfile(text) {
    const src = String(text).replace(/^\uFEFF/, "");
    if (/^\s*remote\s+\S+/m.test(src) && /<ca>/.test(src)) {
      if (/^\s*setenv\s+FRIENDLY_NAME\s+"?VPN\b/m.test(src)) throw fullTunnel();
      const hosts = [...src.matchAll(/^\s*remote\s+(\S+)/gm)].map((m) => m[1]);
      return { type: "openvpn", hosts: [...new Set(hosts)] };
    }
    const f = {};
    for (const raw of src.split(/\r?\n/)) {
      const m = raw.match(/^\s*([A-Za-z]+\d*)\s*=\s*(.+?)\s*$/);
      if (m) (f[m[1].toLowerCase()] ||= []).push(m[2]);
    }
    if (!f.publickey || !f.allowedips || !f.endpoint || !f.address) {
      throw new UserError("Это не похоже на профиль AntiZapret. Нужен файл .conf или .ovpn целиком.");
    }
    if (f.publickey.length > 1) throw new UserError("В профиле несколько секций [Peer]. Нужен обычный клиентский профиль.");
    const list = (v) => v.join(",").split(",").map((s) => s.trim()).filter(Boolean);
    const allowed = [];
    for (const item of list(f.allowedips)) {
      if (item.includes(":")) continue; // IPv6 роутер через этот туннель не пускает
      const c = parseCidr(item);
      if (!c) throw new UserError(`Не удалось прочитать адрес в AllowedIPs: ${item}`);
      if (c.len === 0) throw fullTunnel();
      allowed.push(c);
    }
    const address = list(f.address).map(parseAddress).find(Boolean);
    if (!allowed.length || !address) throw new UserError("В профиле нет адресов IPv4.");
    const host = f.endpoint[0].replace(/:\d+$/, "");
    return { type: "wireguard", publicKey: f.publickey[0], address, allowed, hosts: [host], asc: parseAsc(f) };
  }

  /** Маскировка AmneziaWG. command: null — параметры понимает только KeeneticOS 5.1+ (AWG 2.0). */
  function parseAsc(f) {
    if (!f.jc) return null;
    const v = ["jc", "jmin", "jmax", "s1", "s2", "h1", "h2", "h3", "h4"].map((k) => f[k]?.[0]);
    const simple = !f.s3 && !f.s4 && v.every((x) => /^\d+$/.test(x || ""));
    return { command: simple ? `wireguard asc ${v.join(" ")}` : null };
  }

  /** Профиль без параметров AmneziaWG: иначе KeeneticOS до 5.1 его не примет. */
  function stripAsc(text) {
    return String(text).split("\n").filter((l) => !/^\s*(jc|jmin|jmax|[sh][1-4]|i[1-5])\s*=/i.test(l)).join("\n");
  }

  const parseAddress = (s) => {
    const ip = s.split("/")[0];
    return ipToInt(ip) === null ? null : ip;
  };

  function fullTunnel() {
    return new UserError(
      "Это профиль для всего трафика (vpn-…). Генератор ему не нужен: загрузите профиль в роутер и включите «Использовать для выхода в интернет»."
    );
  }

  /** Готовит .ovpn для вставки в роутер. */
  function prepareOvpn(text) {
    const add = ["pull-filter ignore block-outside-dns", ...DNS.map((ip) => `route ${ip}`)];
    const have = new Set(String(text).split(/\r?\n/).map((l) => l.trim()));
    const missing = add.filter((l) => !have.has(l));
    return missing.length ? `${missing.join("\n")}\n${text}` : text;
  }

  /** Блоки верхнего уровня: строка без отступа и всё до закрывающего «!» без отступа. */
  function findBlocks(lines, header) {
    const blocks = [];
    for (let i = 0; i < lines.length; i++) {
      const m = lines[i].match(header);
      if (!m) continue;
      let end = i + 1;
      while (end < lines.length && /^\s/.test(lines[end])) end++;
      if (lines[end] !== "!") throw new UserError(`Не удалось разобрать startup-config: блок «${lines[i]}» не закрыт.`);
      blocks.push({ name: m[1], start: i, end });
      i = end;
    }
    return blocks;
  }

  /** Основной VPN включён, запасной OpenVPN настроен и выключен: два сразу спорили бы за маршруты. */
  function buildWithBackup(configText, profile, backup, opts = {}) {
    const main = buildConfig(configText, profile, opts);
    if (!backup) return main;
    if (backup.type !== "openvpn") throw new UserError("Запасным может быть только OpenVPN.");
    const spare = buildConfig(main.text, backup, { ...opts, iface: opts.backupIface, exclude: main.iface, standby: true });
    return {
      ...spare,
      iface: main.iface,
      changed: main.changed || spare.changed,
      added: [...main.added, ...spare.added],
      removed: [...main.removed, ...spare.removed],
      notes: [...main.notes, ...spare.notes],
      warnings: unique([...main.warnings, ...spare.warnings]),
    };
  }

  function buildConfig(configText, profile, opts = {}) {
    const raw = String(configText).replace(/^\uFEFF/, "");
    const eol = raw.includes("\r\n") ? "\r\n" : "\n";
    const lines = raw.split(/\r?\n/).map((l) => l.trimEnd());
    while (lines.length && !lines[lines.length - 1]) lines.pop();

    const ifaces = findBlocks(lines, /^interface (\S+)$/);
    if (!ifaces.length || !lines.some((l) => l === "system")) {
      throw new UserError("Это не похоже на startup-config от Keenetic.");
    }
    const body = (b) => lines.slice(b.start + 1, b.end).map((l) => l.trim());

    const removed = new Set();
    const inserted = new Map(); // номер строки -> строки, которые встанут перед ней
    const added = [];
    const notes = [];
    const warnings = [];
    const drop = (i) => removed.add(i);
    const insert = (i, items) => {
      if (!items.length) return;
      inserted.set(i, [...(inserted.get(i) || []), ...items]);
      added.push(...items);
    };

    const vpn = pickVpn(ifaces, body, profile, opts);
    const vpnAliases = aliases(vpn, body);
    const vpnLabel = `${vpn.name}`;

    // 1. Само подключение
    for (let i = vpn.start + 1; i < vpn.end; i++) {
      if (/^ip global\b/.test(lines[i].trim())) {
        drop(i);
        notes.push(`${vpnLabel}: выключен выход в интернет через VPN, иначе через него пошёл бы весь трафик`);
      }
    }
    const power = opts.standby ? "down" : "up";
    if (!body(vpn).includes(power)) {
      for (let i = vpn.start + 1; i < vpn.end; i++) if (/^(up|down)$/.test(lines[i].trim())) drop(i);
      insert(vpn.end, [`    ${power}`]);
      notes.push(opts.standby ? `${vpnLabel}: запасное подключение выключено до переключения вручную` : `${vpnLabel}: подключение включено`);
    }
    if (profile.type === "openvpn") {
      if (!body(vpn).includes("openvpn accept-routes")) {
        for (let i = vpn.start + 1; i < vpn.end; i++) if (lines[i].trim() === "no openvpn accept-routes") drop(i);
        insert(vpn.end, ["    openvpn accept-routes"]);
        notes.push(`${vpnLabel}: включено получение маршрутов от сервера`);
      }
    } else {
      const peer = findPeer(lines, vpn, profile.publicKey);
      for (let i = vpn.start + 1; i < vpn.end; i++) {
        if (/^ip address [\d.]+ ?(255\.255\.255\.255|\/32)$/.test(lines[i].trim())) {
          drop(i);
          insert(i, [`    ip address ${profile.address} 255.255.255.0`]);
          notes.push(`${vpnLabel}: маска адреса изменена на /24, чтобы роутер видел шлюз VPN`);
        }
      }
      if (profile.asc && !body(vpn).some((l) => l.startsWith("wireguard asc "))) {
        if (!profile.asc.command) {
          throw new UserError("Роутер не сохранил параметры AWG 2.0. Нужна KeeneticOS 5.1 или новее: обновите роутер, удалите подключение и загрузите профиль заново.");
        }
        insert(peer.start, [`    ${profile.asc.command}`]);
        notes.push(`${vpnLabel}: добавлены параметры маскировки AmneziaWG`);
      }
      const have = new Set();
      for (let i = peer.start + 1; i < peer.end; i++) {
        const m = lines[i].trim().match(/^allow-ips ([\d.]+)(?:\s*(\/\d+|[\d.]+))?/);
        if (m) have.add(netKey(m[1], m[2]));
      }
      const want = [...DNS.map(parseCidr), ...profile.allowed].filter((c) => !have.has(`${c.net} ${c.mask}`));
      insert(peer.end, unique(want.map((c) => `${peer.indent}allow-ips ${c.net} ${c.mask}`)));
      if (want.length) notes.push(`${vpnLabel}: добавлено разрешённых подсетей — ${want.length}`);
    }

    // 2. Маршруты. shortcut: устаревшие не удаляются, лишний адрес просто идёт через VPN;
    // удалять, когда появится способ отличить их от добавленных вручную.
    const tail = [];
    if (profile.type === "wireguard") {
      const have = new Set();
      let foreign = 0;
      const own = parseCidr(`${profile.address}/24`); // уже есть у самого подключения
      const wanted = new Map([...DNS.map(parseCidr), ...profile.allowed].map((c) => [`${c.net} ${c.mask}`, c]));
      for (const line of lines) {
        const m = line.match(/^ip route ([\d.]+)(\/\d+)?(?: (\d+\.\d+\.\d+\.\d+|\/\d+)(?= ))?(.*)$/);
        if (!m) continue;
        // «ip route <узел> <шлюз> …»: второе поле тогда не маска.
        const isMask = m[3] && (m[3].startsWith("/") || /^(255|254|252|248|240|224|192|128|0)\./.test(m[3]));
        const key = netKey(m[1], m[2] || (isMask ? m[3] : undefined));
        if (!wanted.has(key)) continue;
        if (m[4].split(/\s+/).some((w) => vpnAliases.has(w))) have.add(key);
        else foreign++;
      }
      for (const [key, c] of wanted) {
        if (!have.has(key) && key !== `${own.net} ${own.mask}`) tail.push(`ip route ${c.len === 32 ? c.net : key} ${vpn.name} auto`);
      }
      if (tail.length) notes.push(`Добавлено маршрутов через ${vpnLabel} — ${tail.length}`);
      if (foreign) warnings.push(`Для ${foreign} адресов в роутере уже есть маршруты через другое подключение. Проверьте их в разделе «Маршрутизация».`);
    }

    // 3. DNS провайдера и IPv6
    const wans = ifaces.filter((b) => {
      const s = body(b);
      if (b === vpn || VPN_IFACE.test(b.name)) return false;
      return s.some((l) => /^ip global\b/.test(l)) || (s.includes("ip address dhcp") && s.includes("security-level public"));
    });
    if (!wans.length) warnings.push("Не найдено подключение к провайдеру. Отключите его DNS вручную: «Игнорировать DNSv4 интернет-провайдера».");
    let ipv6 = 0;
    for (const wan of wans) {
      const s = body(wan);
      const off = ["no ip name-servers", "ip no name-servers"];
      if (!s.some((l) => off.includes(l))) {
        for (let i = wan.start + 1; i < wan.end; i++) if (lines[i].trim() === "ip name-servers") drop(i);
        insert(wan.end, ["    no ip name-servers"]);
        notes.push(`${wan.name}: DNS провайдера больше не используется`);
      }
      if (opts.disableIpv6 !== false) {
        for (let i = wan.start + 1; i < wan.end; i++) {
          if (/^(ipv6 (address|prefix|name-servers)\b|ipv6cp$)/.test(lines[i].trim())) {
            drop(i);
            ipv6++;
          }
        }
      }
      if (/^(PPTP|L2TP)/i.test(wan.name)) {
        warnings.push(`Провайдер подключён через ${wan.name}. Если его сервер задан именем, а не IP-адресом, без DNS провайдера интернет может не подняться.`);
      }
    }
    if (ipv6) notes.push("Отключён IPv6 у провайдера, чтобы сайты не открывались мимо VPN");

    // 4. DNS роутера
    const wanNames = new Set(wans.flatMap((b) => [...aliases(b, body)]));
    const haveDns = new Set();
    const oldDns = [];
    lines.forEach((line, i) => {
      const m = line.match(/^ip name-server (\S+)(?: (\S+)(?: on (\S+))?)?$/);
      if (!m) return;
      const [, server, domain, on] = m;
      if (domain && domain !== '""') {
        haveDns.add(`${server} ${domain}`);
        return;
      }
      if (!on && DNS.includes(server)) haveDns.add(server);
      else if (!on || wanNames.has(on) || (profile.type === "wireguard" && vpnAliases.has(on))) {
        drop(i);
        oldDns.push(server);
      } else if (!vpnAliases.has(on)) {
        warnings.push(`DNS-сервер ${server} привязан к подключению ${on}. Он может отвечать вместо AntiZapret.`);
      }
    });
    if (oldDns.length) notes.push(`Убраны прежние DNS-серверы: ${unique(oldDns).join(", ")}`);
    const newDns = DNS.filter((ip) => !haveDns.has(ip));
    tail.push(...newDns.map((ip) => `ip name-server ${ip}`));
    if (newDns.length) notes.push(`Добавлены DNS-серверы, запросы к ним идут через VPN: ${newDns.join(", ")}`);

    for (const host of profile.hosts) {
      if (ipToInt(host) !== null) continue;
      const boot = BOOTSTRAP_DNS.find((ip) => !(profile.allowed || []).some((c) => contains(c, ip)));
      if (!boot) {
        warnings.push(`Укажите в подключении IP-адрес сервера вместо ${host}: иначе роутер может не найти его после перезагрузки.`);
      } else if (!haveDns.has(`${boot} ${host}`)) {
        tail.push(`ip name-server ${boot} ${host}`);
        notes.push(`Адрес VPN-сервера ${host} роутер узнаёт через ${boot}, минуя VPN`);
      }
    }

    const [proxy] = findBlocks(lines, /^(dns-proxy)$/);
    if (proxy) {
      let secure = 0;
      let filter = 0;
      for (let i = proxy.start + 1; i < proxy.end; i++) {
        const l = lines[i].trim();
        if (/^(tls|https) upstream\b/.test(l)) { drop(i); secure++; }
        else if (/^filter engine\b/.test(l)) { drop(i); filter++; }
        else if (l === "no intercept enable") drop(i);
      }
      if (!body(proxy).includes("intercept enable")) {
        insert(proxy.end, ["    intercept enable"]);
        notes.push("DNS-запросы устройств в обход роутера теперь перехватываются");
      }
      if (secure) warnings.push("Убраны серверы DNS-over-TLS / DNS-over-HTTPS: они отвечали бы мимо AntiZapret.");
      if (filter) warnings.push("Выключен контентный фильтр (например, AdGuard или SkyDNS): он отвечал бы вместо AntiZapret.");
    } else {
      tail.push("dns-proxy", "    intercept enable", "!");
      notes.push("DNS-запросы устройств в обход роутера теперь перехватываются");
    }

    const out = [];
    lines.forEach((line, i) => {
      if (inserted.has(i)) out.push(...inserted.get(i));
      if (!removed.has(i)) out.push(line);
    });
    out.push(...tail);
    added.push(...tail);

    return {
      text: out.join(eol) + eol,
      iface: vpn.name,
      changed: added.length > 0 || removed.size > 0,
      added,
      removed: [...removed].sort((a, b) => a - b).map((i) => lines[i]),
      notes,
      warnings,
    };
  }

  const unique = (a) => [...new Set(a)];

  function aliases(block, body) {
    const names = [block.name];
    for (const l of body(block)) {
      const m = l.match(/^rename (\S+)$/);
      if (m) names.push(m[1]);
    }
    return new Set(names);
  }

  function findPeer(lines, block, publicKey) {
    for (let i = block.start + 1; i < block.end; i++) {
      const m = lines[i].match(/^(\s+)wireguard peer (\S+)/);
      if (!m || m[2] !== publicKey) continue;
      let end = i + 1;
      while (end < block.end && lines[end].trim() !== "!") end++;
      if (end === block.end) throw new UserError(`Не удалось разобрать startup-config: настройки сервера в ${block.name} не закрыты.`);
      return { start: i, end, indent: `${m[1]}${m[1]}` };
    }
    return null;
  }

  function pickVpn(ifaces, body, profile, { iface, exclude, standby }) {
    if (profile.type === "openvpn") {
      const title = (b) => (body(b).find((l) => l.startsWith("description ")) || "").slice(12).replace(/^"|"$/g, "");
      const role = standby ? "backup" : "main";
      const list = ifaces.filter((b) => /^OpenVPN\d+$/.test(b.name) && b.name !== exclude);
      if (!list.length && /^OpenVPN/.test(exclude || "")) throw new UserError("В роутере только одно подключение OpenVPN. Добавьте и запасное (шаг 1), затем скачайте startup-config заново.");
      if (!list.length) throw new UserError("В startup-config нет подключения OpenVPN. Сначала создайте его в роутере (шаг 1), затем скачайте startup-config заново.");
      const named = list.filter((b) => title(b) === OVPN_NAMES[role]);
      const found = list.find((b) => b.name === iface) || (named.length === 1 && named[0]) || (list.length === 1 && list[0]);
      if (found) return found;
      const e = new UserError(`В роутере несколько подключений OpenVPN. Выберите ${standby ? "запасное" : "основное"} в шаге 2.`);
      e.role = role;
      e.choices = list.map((b) => ({ name: b.name, label: title(b) }));
      throw e;
    }
    const found = ifaces.filter((b) => {
      const s = body(b);
      return (
        /^Wireguard\d+$/.test(b.name) &&
        s.some((l) => l.split(/\s+/).slice(0, 3).join(" ") === `wireguard peer ${profile.publicKey}`) &&
        s.some((l) => l.startsWith(`ip address ${profile.address}`) && !/\d/.test(l[11 + profile.address.length] || ""))
      );
    });
    if (!found.length) throw new UserError("В startup-config нет подключения с этим профилем. Сначала загрузите этот же .conf в роутер (шаг 1), затем скачайте startup-config заново.");
    if (found.length > 1) throw new UserError(`Профиль загружен в роутер несколько раз (${found.map((b) => b.name).join(", ")}). Удалите лишние подключения и скачайте startup-config заново.`);
    return found[0];
  }

  root.AZKeenetic = { UserError, parseCidr, parseProfile, prepareOvpn, stripAsc, buildConfig, buildWithBackup };
  if (typeof module !== "undefined") module.exports = root.AZKeenetic;
})(typeof globalThis !== "undefined" ? globalThis : this);
