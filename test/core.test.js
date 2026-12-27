const test = require("node:test");
const assert = require("node:assert/strict");
const { parseProfile, prepareOvpn, stripAsc, buildConfig, buildWithBackup, parseCidr } = require("../docs/core.js");

const KEY = "A".repeat(43) + "=";
const conf = (over = {}) => `[Interface]
PrivateKey = ${"P".repeat(43)}=
Address = ${over.address || "10.29.8.2/32"}
DNS = 10.29.8.1
${over.asc || ""}

[Peer]
PublicKey = ${KEY}
Endpoint = ${over.endpoint || "vpn.example.com:52443"}
AllowedIPs = ${over.allowed || "10.29.8.0/24, 10.30.0.0/15, 104.16.0.0/12"}
PersistentKeepalive = 15
`;
const ovpn = `client\nremote vpn.example.com 50443 udp4\nsetenv FRIENDLY_NAME "AntiZapret vpn.example.com [x]"\n<ca>\nx\n</ca>\n`;

const router = (extra = "", vpnExtra = "") => `! $$$ Model: Keenetic Hopper
system
    hostname Keenetic-1111
!
user admin
    password md5 0123
!
interface GigabitEthernet1
    rename ISP
    security-level public
    ip address dhcp
    ip global 700
    ipv6 address auto
    ipv6 name-servers auto
    up
!
interface Bridge0
    rename Home
    security-level private
    ip address 192.168.1.1 255.255.255.0
    up
!
interface Wireguard0
    description work
    ip address 10.9.0.2 255.255.255.255
    wireguard peer ${"B".repeat(43)}= !work
        allow-ips 10.9.0.0 255.255.255.0
    !
    up
!
interface Wireguard1
    description az
    security-level public
    ip address 10.29.8.2 255.255.255.255
${vpnExtra}    wireguard peer ${KEY} !az
        endpoint vpn.example.com:52443
        allow-ips 10.29.8.0 255.255.255.0
        allow-ips 10.30.0.0 255.254.0.0
    !
    up
!
interface OpenVPN0
    description az-ovpn
    up
!
ip route 192.168.50.0 255.255.255.0 Home auto
ip name-server 9.9.9.9
ip name-server 10.0.0.5 corp.local
ip name-server 10.29.8.1 "" on Wireguard1
service dns-proxy
${extra}dns-proxy
    rebind-protect auto
    tls upstream 9.9.9.9 sni dns.quad9.net
!
`;

test("WireGuard: маршруты, DNS и подсети добавлены, чужое не тронуто", () => {
  const src = router();
  const r = buildConfig(src, parseProfile(conf()));
  assert.equal(r.iface, "Wireguard1");
  for (const line of [
    "ip route 1.1.1.1 Wireguard1 auto",
    "ip route 104.16.0.0 255.240.0.0 Wireguard1 auto",
    "        allow-ips 8.8.8.8 255.255.255.255",
    "    ip address 10.29.8.2 255.255.255.0",
    "    no ip name-servers",
    "    intercept enable",
    "ip name-server 1.1.1.1",
    "ip name-server 77.88.8.8 vpn.example.com",
  ]) assert.ok(r.text.split("\n").includes(line), line);
  assert.deepEqual(r.removed, [
    "    ipv6 address auto",
    "    ipv6 name-servers auto",
    "    ip address 10.29.8.2 255.255.255.255",
    "ip name-server 9.9.9.9",
    'ip name-server 10.29.8.1 "" on Wireguard1',
    "    tls upstream 9.9.9.9 sni dns.quad9.net",
  ]);
  // Кроме перечисленного, все исходные строки остались и в том же порядке.
  const out = r.text.split("\n");
  let pos = -1;
  for (const line of src.trimEnd().split("\n").filter((l) => !r.removed.includes(l))) {
    pos = out.indexOf(line, pos + 1);
    assert.notEqual(pos, -1, line);
  }
  // Новые подсети попали в блок нужного подключения, а не рабочего.
  const work = r.text.slice(r.text.indexOf("interface Wireguard0"), r.text.indexOf("interface Wireguard1"));
  assert.ok(!work.includes("1.1.1.1"));
});

test("AWG 2.0: своя подсеть, параметры маскировки в роутере не тронуты", () => {
  const asc = '    wireguard asc 4 8 120 64 53 1-2 3-4 5-6 7-8 78 8 "<b 0xc3>"\n';
  const src = router("", asc).replaceAll("10.29.8.2", "10.29.9.2");
  const text = conf({ address: "10.29.9.2/32", allowed: "10.29.9.0/24, 10.29.8.1/32, 10.30.0.0/15", asc: "Jc = 4\nS3 = 78\nS4 = 8\nH1 = 1-2\nH4 = 7-8" });
  const r = buildConfig(src, parseProfile(text));
  assert.ok(r.text.includes(asc));
  assert.ok(r.added.includes("ip route 10.29.8.1 Wireguard1 auto"));
});

test("повторная обработка ничего не меняет", () => {
  for (const [p, text] of [["wg", conf()], ["ovpn", ovpn]]) {
    const once = buildConfig(router(), parseProfile(text)).text;
    const twice = buildConfig(once, parseProfile(text));
    assert.equal(twice.text, once, p);
    assert.equal(twice.changed, false, p);
  }
});

const awg15 = conf({ asc: "Jc = 100\nJmin = 20\nJmax = 100\nS1 = 0\nS2 = 0\nH1 = 1\nH2 = 2\nH3 = 3\nH4 = 4\nI1 = <b 0xcb00>" });

test("AmneziaWG 1.5 на старой прошивке: параметры встают перед peer нужного подключения", () => {
  const lines = buildConfig(router(), parseProfile(awg15)).text.split("\n");
  const i = lines.indexOf("    wireguard asc 100 20 100 0 0 1 2 3 4");
  assert.ok(lines[i + 1].startsWith(`    wireguard peer ${KEY}`));
  assert.equal(lines.filter((l) => l.includes("wireguard asc")).length, 1);
  const clean = stripAsc(awg15);
  assert.ok(!/^(Jc|S1|H4|I1) =/m.test(clean));
  assert.equal(parseProfile(clean).allowed.length, 3);
  assert.equal(parseProfile(clean).asc, null);
});

test("AWG 2.0 без параметров в роутере: отказ, а не молчаливая порча", () => {
  assert.throws(() => buildConfig(router(), parseProfile(awg15.replace("H1 = 1", "H1 = 1-5"))), /5\.1/);
});

test("«ip global» снимается только с VPN", () => {
  const r = buildConfig(router("", "    ip global 500\n"), parseProfile(conf()));
  assert.ok(!r.text.includes("ip global 500"));
  assert.ok(r.text.includes("ip global 700"));
});

test("запись маски через префикс и маршрут через шлюз распознаются", () => {
  const extra = "ip route 104.16.0.0/12 Wireguard1 auto\nip route 1.1.1.1 10.29.8.1 Wireguard1 auto\n";
  const r = buildConfig(router(extra), parseProfile(conf()));
  assert.equal(r.added.filter((l) => /^ip route (104|1\.1)/.test(l)).length, 0);
});

test("переводы строк Windows сохраняются", () => {
  const r = buildConfig(router().replace(/\n/g, "\r\n"), parseProfile(conf()));
  assert.equal(r.text.replace(/\r\n/g, "").includes("\n"), false);
});

test("OpenVPN: принимает маршруты сервера, своих маршрутов не добавляет", () => {
  const r = buildConfig(router(), parseProfile(ovpn));
  assert.equal(r.iface, "OpenVPN0");
  assert.ok(r.added.includes("    openvpn accept-routes"));
  assert.ok(!r.added.some((l) => l.startsWith("ip route")));
  assert.equal(prepareOvpn(prepareOvpn(ovpn)), prepareOvpn(ovpn));
});

test("несколько OpenVPN: просит выбрать", () => {
  const src = router("interface OpenVPN1\n    up\n!\n");
  assert.throws(() => buildConfig(src, parseProfile(ovpn)), (e) => e.choices.length === 2);
  assert.equal(buildConfig(src, parseProfile(ovpn), { iface: "OpenVPN1" }).iface, "OpenVPN1");
});

test("запасной OpenVPN: основной включён, запасной настроен и выключен, повтор без изменений", () => {
  const block = (text, name) => text.split(`interface ${name}\n`)[1].split("\n!\n")[0].split("\n").map((l) => l.trim());
  // Как после переключения вручную: основной выключен, запасной работает.
  const src = router().replace(/(interface Wireguard1\n[^]*?\n    )up\n/, "$1down\n");
  assert.ok(block(src, "Wireguard1").includes("down"));
  const r = buildWithBackup(src, parseProfile(conf()), parseProfile(ovpn));
  const [main, spare] = [block(r.text, "Wireguard1"), block(r.text, "OpenVPN0")];
  assert.ok(main.includes("up") && !main.includes("down"));
  assert.ok(spare.includes("down") && !spare.includes("up") && spare.includes("openvpn accept-routes"));
  assert.ok(block(r.text, "Wireguard0").includes("up"));
  assert.equal(buildWithBackup(r.text, parseProfile(conf()), parseProfile(ovpn)).changed, false);
});

test("OpenVPN + запасной OpenVPN с другого сервера: роли по именам или по выбору", () => {
  const two = (a, b) => router(`interface OpenVPN1\n    description ${b}\n    up\n!\n`).replace(/(interface OpenVPN0\n)(    description .*\n)?/, `$1    description ${a}\n`);
  const other = parseProfile(ovpn.replaceAll("vpn.example.com", "two.example.org"));
  const off = (r) => ["OpenVPN0", "OpenVPN1"].filter((n) => /\n {4}down\n/.test(r.text.split(`interface ${n}\n`)[1].split("\n!\n")[0] + "\n"));
  const run = (src, opts) => buildWithBackup(src, parseProfile(ovpn), other, opts);

  const r = run(two('"AZ-backup"', "AZ-main"));
  assert.deepEqual([r.iface, off(r)], ["OpenVPN1", ["OpenVPN0"]]);
  assert.ok(r.text.includes("ip name-server 77.88.8.8 vpn.example.com") && r.text.includes("ip name-server 77.88.8.8 two.example.org"));
  assert.equal(run(r.text).changed, false);

  assert.throws(() => run(two("a", "b")), (e) => e.role === "main" && e.choices.length === 2);
  assert.deepEqual(off(run(two("a", "b"), { iface: "OpenVPN0" })), ["OpenVPN1"]); // оставшееся — запасное
  assert.throws(() => run(router()), /только одно подключение/);
});

for (const [name, fn] of [
  ["запасной не OpenVPN", () => buildWithBackup(router(), parseProfile(conf()), parseProfile(conf()))],
  ["профиль для всего трафика", () => parseProfile(conf({ allowed: "0.0.0.0/0, ::/0" }))],
  ["посторонний текст", () => parseProfile("hello")],
  ["битый AllowedIPs", () => parseProfile(conf({ allowed: "10.0.0.0/33" }))],
  ["профиль ещё не загружен в роутер", () => buildConfig(router(), parseProfile(conf({ address: "10.29.8.22/32" })))],
  ["не startup-config", () => buildConfig("hello", parseProfile(conf()))],
  ["обрезанный startup-config", () => buildConfig(router().split("interface OpenVPN0")[0] + "interface OpenVPN0\n    up", parseProfile(conf()))],
]) test(`отказ: ${name}`, () => assert.throws(fn, { constructor: require("../docs/core.js").UserError }));

test("parseCidr обнуляет биты узла", () => {
  assert.deepEqual(parseCidr("104.23.1.9/12"), { net: "104.16.0.0", mask: "255.240.0.0", len: 12 });
});
