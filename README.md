# SixRay

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/sahand363/sixray/main/install.sh)
```

Run it as root on the **Iran (main) server**. It asks nothing, installs the panel and **SixRay's own Xray core**, prints the panel address and login, and opens the SSH menu (`sixray` any time later).

## What's new in v0.5.14
- **Clean IP bank uploads are accepted through a VPN or from abroad** when the token is valid. The operator is the one the upload names (`op`), else the one of the request's address; with neither, `400 operator unknown: pick your operator in SixSpeed`.
- A run made with a VPN on (`vpn:true`) is accepted, but its IPs only go to "maybe clean" and its speeds rank nothing (`vpn:true`, `vpnAsSuspects:n` in the response).

## What's new in v0.5.13
- **Every clean IP of a CDN inbound is used.** The main list goes to every client; operator lists are added to it. A client's operator can be "All operators" (the default: every operator list), "Only the main list", or one operator. Links from an operator list carry its short name (MCI, MTN, TCI …).
- The CDN create form has the per-operator boxes and "Pick from the clean IP bank" too (XHTTP and WebSocket).
- New option: Psiphon country links through every address, not only the first (off by default).

## What's new in v0.5.12
- CDN inbounds can use **WebSocket + TLS** as well as XHTTP (choose it when you make or edit the inbound). The node's agent updates itself to 0.5.12. Upload through this server stays XHTTP only.
- New option for a CDN inbound with "upload through this server" on: **only the ⬆IR links** in the subscription (the usual CDN links are hidden).
- **Addresses per operator**: each client can have an operator (chosen by hand in the client). A CDN inbound can keep a list of clean IPs per operator; that operator's clients get those addresses in their links, the others get the usual list. Fill the lists from the Clean IPs page (tick IPs → Add to inbound) or in the inbound's form (Pick from the clean IP bank).
- The "Paste results" box is bigger and counts the IPs (200 per paste).

## What's new in v0.5.11
- New list **Maybe clean** on the Clean IPs page: IPs SixSpeed (0.6.4+) saw answer TLS but not pass the tunnel test, kept per operator apart from the healthy list (never in links or subscriptions), with counts. SixSpeed's "Retest bank" gets them from `GET /ib/{path}/list` (`suspects`); one working test moves an IP to the normal list (usual pending / trust rules), failing in 4 runs on 2 days deletes it. VPN / non-Iranian / suspicious runs are refused or ignored as before.
- Fix: "Paste results" could read a wrong speed (e.g. 2018.7 Mbps) when a copied table row stuck a number of the settings column (10-20) to the speed. Those wrongly added IPs are removed once, on update. Lines marked failed are now stored as failed.

## What's new in v0.5.10
- The clean IP bank keeps the **client settings** SixSpeed (0.6.1+) tested each IP with: fingerprint, XHTTP mode, ALPN, xmux, fragment, and the link (transport + domain) they are for. Each IP shows the settings of its newest good test.
- New card **Best client settings per operator**: what most of each operator's top 10 usable IPs worked with, with how many agree. **Apply to inbound** puts them in the inbound's client settings in one click (only the links change). Fragment is shown but cannot go in a link. Pending, switched-off and suspicious (VPN-like) results do not count.
- `GET /ib/{path}/list` now returns each IP's settings (`cfg`, `net`, `host`; optional `?net=&host=`), so SixSpeed's retest uses them. Older SixSpeed uploads still work.

## What's new in v0.5.9
- New page **Clean IPs**: a bank of Cloudflare IPs that work from inside Iran, per operator (MCI, Irancell, TCI, … read from the sender's address with a built-in list) and port, ranked by the median speed and ping of recent tests. Tick to use, 📌 to pin on top, approve, note, delete.
- Contributor tokens: one line per person (`sixray-ib://…`) to paste in SixSpeed. It can only send test results, on its own address outside the panel path; revocable, with uploads per day, IPs per upload and a trust level (new = their new IPs wait until someone else confirms them).
- Guards: uploads not from an Iranian network (VPN) are refused; a run where most random IPs pass is marked suspicious; a run on a weak line does not move scores; an IP is switched off by itself only after failing to connect in 3 runs on 2 days; pinned IPs never are.
- "Paste results": SixSpeed `results.txt` / `found-ips.txt` or a plain IP list. Stored in `/etc/sixray/ipbank.json`.

## What's new in v0.5.8
- Fix: "Update agent" on a node could fail with `rename .tmp : no such file or directory` (the running agent could not find its own file). The agent now falls back to `/usr/local/bin/sixray`. A node that already shows this error needs one `systemctl restart sixray-node` (or Redeploy) first.

## What's new in v0.5.7
- New exit choice on the node: "Everything via WARP (IPv4)". Every site, also the ones with IPv6, leaves through WARP.
- New tick on each inbound: "YouTube & Google via WARP". Fixes YouTube saying "not available in your country" when Google places the node IPv6 in another country; other sites stay as before.
- Works for normal and CDN inbounds. Needs agent 0.5.7 (updated automatically).

## What's new in v0.5.6
- Psiphon country links of a CDN inbound with "Upload through this server" also come in an ⬆IR version (upload through the Iran server, download through Cloudflare). Panel only; the node needs nothing new.

## What's new in v0.5.5
- **CDN inbound: upload through the Iran server (for clients without IPv6):** in Edit of a CDN inbound, tick "Upload through this server". Extra links (marked ⬆IR) are added next to the usual CDN links: the upload goes to the Iran server, which passes it on untouched over IPv6 to the node (REALITY on its own port), and the download comes through Cloudflare. Works with IPv4-only internet; the Iran server carries only the small upload part. The node serves both halves from one XHTTP inbound (two front doors with fallbacks), so clients, usage, limits, WARP and Psiphon countries stay as they are, and the usual CDN links keep working. The Test button also checks the upload door and the relay. Needs node agent 0.5.5 (updated by the panel by itself).

## What's new in v0.5.4

- **Direct download inbound (XHTTP + REALITY, no Cloudflare):** new preset "XHTTP Reality · direct download from node". The client sends its upload to the Iran server, which passes it on untouched over IPv6 to the node; the download comes straight from the node's IPv6 (XHTTP `downloadSettings` in the link). So the Iran server carries almost none of these clients' traffic, and no domain is needed. Same port on the Iran server and on the node; the node opens it in its firewall. Exit, WARP, Psiphon countries, limits and usage work as for CDN inbounds. The client's internet needs IPv6 for the download part (most mobile networks have it); the normal links stay for everyone else. The Test button checks the agent, Xray on the node, the port from the Iran server and the relay. Needs node agent 0.5.4 (updated by the panel by itself).

## What's new in v0.5.3

- **Client settings per inbound:** in Edit, a new part sets what goes into the clients' links and subscription: TLS fingerprint, ALPN, XHTTP mode, xmux (number of connections, e.g. 4-6) and the port in the links. Put there what SixSpeed found best. The server does not change. WebSocket always gets http/1.1. A different Cloudflare port in the links (e.g. 443) needs an Origin Rule in Cloudflare that sends it to the inbound's port. Fragment cannot go in a link; set it in the client app.

## What's new in v0.5.2

- **Xray 26.12.22 fix on nodes (important):** the new Xray no longer reads the nested `servers` form of SOCKS outbounds, so a node with Psiphon countries could not start its Xray. Nodes now write the flat form (Xray 25.10 and later; older Xray keeps the old form).
- **Countries on CDN inbounds:** a CDN inbound with the WARP exit now gets the node's Psiphon countries too (one extra link per country, "🇩🇪 DE - name", through the first link address).
- **Edit inbounds:** every inbound card has Edit: name, port and path; on a CDN inbound also the domain, the link addresses and a new certificate. A port that fails on the node is put back.
- **Test on CDN inbounds:** checks the node agent, Xray on the node, who holds the port on the node, whether the port answers from outside, whether the domain goes through Cloudflare (orange cloud), and whether Cloudflare reaches the node (52x errors explained), and WARP on the node for IPv4.

## What's new in v0.5.1

- **CDN inbound picks its port:** leave the port empty and the node lists which Cloudflare HTTPS ports (443, 2053, 2083, 2087, 2096, 8443) are free on it; SixRay takes the first free one.
- The node opens the CDN port in its own firewall (ufw, firewalld or ip6tables; the ip6tables rule is set again at every start).
- After adding a CDN inbound the panel checks from the Iran server, over IPv6, that the port answers TLS. With an automatic port it moves on to the next free one until one answers; when none does (or a port you chose does not) it warns that the provider's cloud firewall is blocking it.
- Needs node agent 0.5.1 (updated by the panel by itself).

## What's new in v0.5.0

- **Xray 26.12.22 fix (important):** Xray 26.12.22 (released 2026-12-23) no longer reads the old nested `vnext` form of VLESS outbounds, so the Iran Xray did not start with it (every inbound that exits through a node). SixRay now writes the flat form (Xray 25.9 and later); with an Xray older than 25.9 it still writes the old form.
- **CDN inbound (Cloudflare → node):** a new inbound type that runs on the exit node itself: client → Cloudflare (clean IP, your domain) → the node over IPv6 → internet. The Iran server carries none of this traffic, and clients with IPv4 only reach an IPv6-only node. VLESS + XHTTP + TLS (REALITY cannot go through a CDN), on a Cloudflare HTTPS port (443, 2053, 2083, 2087, 2096, 8443).
  - In Cloudflare: an AAAA record for a (sub)domain → the node's IPv6, Proxied (orange cloud); SSL/TLS mode Full (strict); SSL/TLS → Origin Server → Create certificate, and paste the certificate and key into the inbound form.
  - Addresses for the links: clean Cloudflare IPs (one link each), or empty for the domain itself. They and the certificate can be changed later (CDN settings).
  - Clients, limits and expiry stay in the panel: the node gets the active clients (again whenever they change) and the panel pulls their traffic from the node every minute (also in the SixRay usage chart). Exit on the node: IPv6 direct + IPv4 via WARP, or IPv6 only. Psiphon countries are not offered on CDN inbounds yet.
  - Needs node agent 0.5.0: the panel updates the agent by itself when the first CDN inbound is added.

## What's new in v0.4.1

- **Server traffic counted more exactly:** only the server's real network cards are counted now (interfaces with a device). Tunnels with any name (6to4/sit such as `6to4tun_IR`, `he-ipv6`, GRE, WireGuard/WARP), bridges, VLANs and container links are no longer added on top of the card they leave through. A ? on the chart explains that a relay server sees each byte of a user twice (in, then out to the node), so the server total is about twice what the users used.
- **Daily SixRay usage:** a second chart on the Dashboard with what SixRay's clients downloaded and uploaded through SixRay's own Xray, counted once (country links included), per day for 7 days or a month (kept 62 days in `/etc/sixray/usage-daily.json`). It starts counting after this update.

## What's new in v0.4.0

- **Client folders:** the Clients tab shows your own clients first, then a folder **📦 SubMaster** for the clients SubMaster made and a folder **🧪 Free trials** for its trials (`sm-t-…`). Folders are closed by default and remember open/closed; each header shows how many clients and their total usage.
- **By state inside the folders:** 🟢 active · 🟡 ending soon (3 days or 10% of the volume left) · ⏸ paused · 🔴 ended.
- **Search and month filter:** a name search and a month filter (created in / expires in; Persian calendar when the panel is in Persian) work across all clients and open the folders that match. The search box keeps what you typed while the list refreshes.
- A SubMaster client's name is read-only in the edit form. Nothing changes in SubMaster or the node protocol.

## What's new in v0.3.1

- **SubMaster only touches its own clients.** A client SubMaster made is marked as SubMaster's; SubMaster can no longer see, change, pause or delete a client made in SixRay, even one whose name starts with `sm-`. Clients made by v0.3.0 are recognised automatically. In the panel, new client names cannot start with `sm-` (kept for SubMaster), and a SubMaster client's name cannot be changed (SubMaster finds it by its name); everything else about it can still be edited.
- **Tests on every upload:** GitHub Actions runs gofmt, `go vet` and the tests on every push to main and every pull request; a `v*` tag still builds the release.

## What's new in v0.3.0

- **SubMaster node:** Dashboard → SubMaster: paste the pairing code from SubMaster (Nodes → Add) and tick the inbounds SubMaster may use. SubMaster can then make, renew, pause and delete only clients named `sm-…` on those inbounds (with their country links); nothing else in SixRay is visible to it or changed. Limits and expiry are enforced by SixRay as for any client. SixRay connects out to SubMaster, so SubMaster can be on this same server or another one (no port to share, no service touched). The changes of one poll are written to SixRay's Xray in one go.
- Includes v0.2.3 (new look) below.

## What's new in v0.2.3

- **New look, same as XRay One:** XRay One's themes (Classic, X1 gold, X1 Violet, X1 Mint; Auto / Light / Dark / Black; high contrast) with the ◐ button, Vazirmatn font, globe language picker (English / فارسی, RTL), mobile bottom menu. Menu in XRay One's order: Dashboard · Inbounds · Clients · Nodes. Theme and language are kept in the browser.
- **Dashboard:** Xray status/version, SixRay version, clients (inbounds, online), total traffic; nodes, WARP and countries at a glance; server status: CPU / RAM / swap / disk gauges with a live CPU-RAM chart, uptime, load, TCP/UDP connections, IPv4/IPv6, OS; live network speed chart and totals; daily server traffic (7 days / month, kept 62 days in `/etc/sixray/traffic-daily.json`). Read from `/proc`, no new dependencies. Everything else works as before.

## What's new in v0.2.2

- **Countries now work on IPv6-only nodes.** warp-plus is gone: its own WARP tunnel failed on real IPv6-only nodes (`connection test failed`, so every country showed `connection refused`). Each ticked country now runs **Psiphon itself** (psiphon-tunnel-core, built into the `sixray` binary, nothing extra to download) as `sixray-psiphon@XX.service`, with its own data dir and free local SOCKS/HTTP ports. Psiphon reaches its servers through a local SOCKS inbound of the node's Xray that goes into the node's **working WARP**. Links (`🇩🇪 DE - <inbound>`), traffic counting and the UDP 443 block are unchanged.
- **Clearer country status:** "Psiphon connecting…" with how long, the last Psiphon message, "no Psiphon server in XX right now", or "WARP on this node is down", instead of a raw `connection refused`.
- **Update:** the panel updates an older node agent by itself when the node has countries (or press **Update agent**). The new agent stops and removes the old `sixray-cfon@XX` units, the warp-plus binary and its data.

## What's new in v0.2.1

- **SSL: port 80 is freed from any program.** Let's Encrypt (menu SSL option 1 and automatic renewals) finds who holds TCP 80 (IPv4 + IPv6) and maps it to its systemd service or docker container, including other Xray installs such as XRay One (`xray-one-agent.service`, which holds 80 and 443), `xray.service`, nginx, panels and docker. It stops it, gets the certificate (HTTP-01), and **always starts it again** (also on error or Ctrl-C) and checks it is active: downtime is a few seconds. Every step is printed. SSH is never stopped; SixRay's own panel just releases its port for the check. nginx that serves the domain still uses webroot (no downtime). A program that is not a service/container: TLS-ALPN-01 on 443 instead (443 freed the same way). Files and configs of other installs are never changed. Renewal retries after 6 h on failure.

## What's new in v0.2.0

- **Exit per inbound:** each inbound that leaves through a node chooses *IPv6 direct + IPv4 via WARP* (default; every older inbound stays like this) or *IPv6 only* (IPv4-only sites are blocked). Same node link port, no new port.
- **Countries (Psiphon):** in a node's card tick countries (31: AT AU BE BG CA CH CZ DE DK EE ES FI FR GB HR HU IE IN IT JP LV NL NO PL PT RO RS SE SG SK US). Each runs its own Psiphon client on the node (built into `sixray`, reaching Psiphon through the node's WARP; warp-plus until v0.2.1), and every WARP inbound of that node gets extra links named `🇩🇪 DE - <inbound name>` (per-client and all-configs subscriptions). Status, exit IP, country seen and a Test per country are in the card. Psiphon is slower than plain WARP; QUIC (UDP 443) is blocked on these paths. Traffic of the country links counts to the client. Unticking stops the country and removes its links.
- **Routing fix (node):** v0.1.x sent every *domain* through WARP. Now a site with an IPv6 address really goes out directly over the node's IPv6 and only IPv4-only sites use WARP, so for many sites the exit IP becomes the node's IPv6 instead of a WARP IPv4. Needs agent 0.2.0: press **Update agent** on each node (the panel also updates an older agent by itself when you use IPv6-only or countries on it).
- **SSL like XRay One:** Let's Encrypt (menu and automatic renewals) asks nothing: it shows who uses port 80; uses the nginx webroot when nginx serves the domain; otherwise stops that service for about a minute and always starts it again (never xray, x-ui/other panels, docker, ssh or SixRay; changed in v0.2.1); if it cannot, it uses TLS-ALPN-01 on port 443 when free. Port 80/443 is opened in ufw/firewalld/iptables for the check and closed again. Never self-signed.

**Own Xray, coexists with other Xray installs.** SixRay runs its own independent Xray on the Iran server: binary `/usr/local/share/sixray/xray` (+ `geoip.dat`/`geosite.dat`), config `/etc/sixray/xray/config.json`, unit `sixray-xray.service`, service user `sixray-xray`. It never reads, replaces, stops or restarts `/usr/local/bin/xray`, `/usr/local/etc/xray/config.json`, `xray.service` or any other Xray process, so it runs next to XRay One, Muse99, x-ui or any other Xray on the same server (ports in use by any other process are never picked). The core is downloaded by SixRay itself from the XTLS GitHub releases with a SHA256 check (no XTLS install script). If GitHub is blocked, use a mirror or a local zip: `SIXRAY_XRAY_URL=<zip url or path> bash install.sh`, or later `sixray install-xray --url <zip url or path>`. If the download fails and another Xray is already on the server, SixRay copies that binary into its own folder (the original is not changed). "Update Xray core" in the menu and panel updates only SixRay's own Xray; uninstall removes only SixRay's own files, unit and user.


**English.** SixRay is a small standalone panel for this path:
`client → Iran server (IPv4 + IPv6) → IPv6 → foreign node with only IPv6 → IPv6 sites directly, IPv4-only sites via Cloudflare WARP (or per inbound: IPv6 only; or a chosen country via Psiphon) → internet`.
The Iran server talks to each node over IPv6 only (VLESS Reality, optional XHTTP). It installs nodes itself over SSH (it uploads `sixray` and `xray`, the node needs no GitHub), or with a one-line join command that downloads from the Iran panel over IPv6.
On the node, Xray's built-in WireGuard outbound reaches WARP over IPv6 and DNS uses IPv6 resolvers.
**IPv6-only test mode:** to test on a server that also has IPv4, turn it on when you add the node, in the node card, or with `sixray node ipv4-block on|off`. It blocks new outgoing IPv4 on the node (loopback and your existing IPv4 SSH session keep working), stays on after reboot, and turns off completely. The node uses IPv6 only for everything whether or not this mode is on.

**فارسی.** SixRay یک پنل سبک و مستقل برای این مسیر است:
`کاربر ← سرور ایران (IPv4 و IPv6) ← IPv6 ← سرور خارج که فقط IPv6 دارد ← سایت‌های IPv6 مستقیم و سایت‌های فقط-IPv4 از طریق WARP (یا برای هر اینباند: فقط IPv6، یا کشور دلخواه با سایفون) ← اینترنت`.
SixRay روی سرور ایران Xray مستقل خودش را اجرا می‌کند (`/usr/local/share/sixray/xray`، کانفیگ `/etc/sixray/xray/config.json`، سرویس `sixray-xray.service`) و به `xray.service` یا هر Xray دیگری (XRay One، Muse99، x-ui و…) دست نمی‌زند، پس کنار آن‌ها کار می‌کند. هسته را خودش از ریلیزهای XTLS با بررسی SHA256 دانلود می‌کند؛ اگر GitHub در دسترس نبود: `sixray install-xray --url <آدرس یا مسیر zip>`.
ارتباط ایران با نود فقط روی IPv6 است (VLESS Reality و در صورت نیاز XHTTP). نصب نود یا با SSH انجام می‌شود (سرور ایران خودش `sixray` و `xray` را آپلود می‌کند و نود به GitHub نیاز ندارد) یا با یک دستور یک‌خطی که فایل‌ها را روی IPv6 از خود پنل ایران دانلود می‌کند.
**حالت تست فقط-IPv6:** برای تست روی سروری که IPv4 هم دارد، این حالت را هنگام افزودن نود، در کارت نود یا با `sixray node ipv4-block on|off` روشن کنید. اتصال‌های جدید IPv4 خروجی روی نود بسته می‌شوند (SSH فعلی شما روی IPv4 قطع نمی‌شود)، بعد از ریبوت می‌ماند و کامل خاموش می‌شود.

**تغییرات v0.5.14**
- **آپلود مخزن آی‌پی تمیز از پشت VPN یا از خارج هم پذیرفته می‌شود** اگر توکن درست باشد. اپراتور همان است که آپلود می‌گوید (`op`)، وگرنه اپراتورِ آدرس درخواست؛ اگر هیچ‌کدام نباشد: `400 operator unknown: pick your operator in SixSpeed`.
- تستی که با VPN روشن انجام شده (`vpn:true`) پذیرفته می‌شود، ولی آی‌پی‌هایش فقط «شاید تمیز» می‌شوند و سرعتش در رتبه‌بندی حساب نمی‌شود.

**تغییرات v0.5.13**
- **همه آی‌پی‌های تمیز اینباند CDN استفاده می‌شوند.** فهرست اصلی برای همه کاربران است و فهرست اپراتورها کنارش اضافه می‌شود. اپراتور هر کاربر می‌تواند «همه اپراتورها» (پیش‌فرض)، «فقط فهرست اصلی» یا یک اپراتور باشد. لینک‌های هر فهرست اسم کوتاه اپراتور را دارند (MCI، MTN، TCI …).
- فرم ساخت اینباند CDN هم خانه‌های اپراتور و «انتخاب از مخزن آی‌پی تمیز» را دارد (XHTTP و WebSocket).
- گزینه تازه: لینک کشورهای Psiphon با همه آدرس‌ها، نه فقط اولی (پیش‌فرض خاموش).

**تغییرات v0.5.12**
- اینباند CDN حالا علاوه بر XHTTP می‌تواند **WebSocket + TLS** باشد (موقع ساخت یا ویرایش انتخاب کنید). ایجنت نود خودش به 0.5.12 به‌روز می‌شود. آپلود از همین سرور فقط با XHTTP است.
- گزینه تازه برای اینباند CDN با «آپلود از همین سرور»: **فقط لینک‌های ⬆IR** در سابسکریپشن بیایند (لینک‌های معمولی CDN پنهان می‌شوند).
- **آدرس برای هر اپراتور**: برای هر کاربر می‌شود دستی اپراتور انتخاب کرد. اینباند CDN برای هر اپراتور فهرست آی‌پی تمیز خودش را دارد؛ کاربران آن اپراتور همان آدرس‌ها را در لینک می‌گیرند و بقیه فهرست معمولی را. فهرست‌ها را از صفحه آی‌پی تمیز (تیک آی‌پی‌ها ← افزودن به اینباند) یا در فرم اینباند (انتخاب از مخزن) پر کنید.
- کادر «چسباندن نتیجه» بزرگ‌تر شد و تعداد آی‌پی‌ها را نشان می‌دهد (۲۰۰ در هر بار).

**تغییرات v0.5.11**
- فهرست تازه **مشکوک به سالم** در صفحه آی‌پی تمیز: آی‌پی‌هایی که در SixSpeed (نسخه 0.6.4 به بعد) به TLS جواب دادند ولی از تست تونل رد نشدند، برای هر اپراتور جدا از فهرست سالم (هیچ‌وقت در لینک و سابسکریپشن نمی‌آیند)، با تعداد. «تست دوباره بانک» در SixSpeed آن‌ها را از `GET /ib/{path}/list` می‌گیرد؛ با یک تست موفق به فهرست اصلی می‌روند (با همان قانون انتظار و اعتماد) و اگر در ۴ تست در ۲ روز رد شوند پاک می‌شوند. ارسال با VPN، از شبکه غیرایرانی و تست مشکوک مثل قبل رد یا نادیده گرفته می‌شود.
- رفع باگ: «چسباندن نتیجه» وقتی ردیف جدول کپی می‌شد و عدد ستون تنظیمات (10-20) به سرعت می‌چسبید، سرعت غلط (مثلاً 2018.7 Mbps) می‌خواند. آی‌پی‌هایی که این‌طور اشتباه اضافه شده بودند بعد از آپدیت یک بار پاک می‌شوند. خط‌هایی که ناموفق علامت دارند حالا ناموفق ذخیره می‌شوند.

**تغییرات v0.5.10**
- بانک آی‌پی تمیز حالا **تنظیمات کلاینت** هر آی‌پی را هم که SixSpeed (نسخه 0.6.1 به بعد) با آن تست کرده نگه می‌دارد: اثر انگشت، حالت XHTTP، ALPN، xmux، fragment و اینکه برای کدام لینک (نوع اتصال و دامنه) است. کنار هر آی‌پی تنظیمات آخرین تست خوبش دیده می‌شود.
- کارت تازه **بهترین تنظیمات کلاینت برای هر اپراتور**: تنظیماتی که بیشتر ۱۰ آی‌پی برتر هر اپراتور با آن کار کرده‌اند، با تعداد موافق‌ها. دکمه **اعمال روی اینباند** با یک کلیک آن را در تنظیمات کلاینت اینباند می‌گذارد (فقط لینک‌ها عوض می‌شوند). Fragment فقط نمایش داده می‌شود چون در لینک جا نمی‌شود. آی‌پی منتظر تأیید، خاموش و تست مشکوک حساب نمی‌شوند.
- `GET /ib/{path}/list` حالا تنظیمات هر آی‌پی را هم برمی‌گرداند تا تست دوباره SixSpeed با همان انجام شود. ارسال‌های نسخه‌های قدیمی SixSpeed هم کار می‌کنند.

**تغییرات v0.5.9**
- صفحه تازه **آی‌پی تمیز**: بانک آی‌پی‌های کلادفلر که از داخل ایران کار می‌کنند، برای هر اپراتور (همراه اول، ایرانسل، مخابرات و… که از آدرس فرستنده تشخیص داده می‌شود) و هر پورت، به ترتیب میانه سرعت و پینگ تست‌های اخیر. تیک استفاده، 📌 سنجاق، تأیید، یادداشت و حذف.
- توکن مشارکت: برای هر نفر یک خط (`sixray-ib://…`) که در SixSpeed چسبانده می‌شود. فقط می‌تواند نتیجه تست بفرستد، از آدرسی جدا از مسیر پنل؛ قابل باطل کردن، با سقف ارسال روزانه، سقف آی‌پی در هر ارسال و سطح اعتماد (تازه‌وارد = آی‌پی جدیدش تا تأیید نفر دیگر منتظر می‌ماند).
- محافظ‌ها: ارسال از شبکه غیرایرانی (VPN) رد می‌شود؛ تستی که بیشتر آی‌پی‌های تصادفی در آن سالم درآیند مشکوک علامت می‌خورد؛ تست با اینترنت ضعیف امتیازها را تکان نمی‌دهد؛ آی‌پی فقط بعد از ۳ تست ناموفق در ۲ روز خودکار خاموش می‌شود؛ آی‌پی سنجاق‌شده هرگز.
- «چسباندن نتیجه»: فایل `results.txt` یا `found-ips.txt` برنامه SixSpeed یا فهرست ساده آی‌پی. ذخیره در `/etc/sixray/ipbank.json`.

**تغییرات v0.5.8**
- رفع خطا: «به‌روزرسانی ایجنت» گاهی با خطای `rename .tmp : no such file or directory` شکست می‌خورد (ایجنت فایل خودش را پیدا نمی‌کرد). حالا از مسیر `/usr/local/bin/sixray` استفاده می‌کند. نودی که الان این خطا را دارد یک بار `systemctl restart sixray-node` (یا نصب مجدد) لازم دارد.

**تغییرات v0.5.7**
- گزینه تازه برای خروجی روی نود: «همه از WARP (IPv4)». همه سایت‌ها، حتی آن‌هایی که IPv6 دارند، از WARP بیرون می‌روند.
- تیک تازه روی هر اینباند: «یوتیوب و گوگل از WARP». برای خطای «در کشور شما در دسترس نیست» یوتیوب؛ بقیه سایت‌ها مثل قبل می‌مانند.
- برای اینباند معمولی و CDN کار می‌کند. نود به agent نسخه 0.5.7 نیاز دارد (خودکار به‌روز می‌شود).

**تغییرات v0.5.6**
- لینک کشورهای Psiphon در اینباند CDN که «آپلود از همین سرور» دارد، نسخه ⬆IR هم دارند (آپلود از سرور ایران، دانلود از Cloudflare). فقط پنل عوض شده و نود چیز تازه‌ای نمی‌خواهد.

**تغییرات v0.5.5**
- **اینباند CDN: آپلود از سرور ایران (برای کاربران بدون IPv6):** در ویرایش اینباند CDN گزینه «آپلود از همین سرور» را بزنید. کنار لینک‌های معمولی CDN لینک‌های تازه با علامت ⬆IR ساخته می‌شود: آپلود به سرور ایران می‌رود و سرور ایران آن را دست‌نخورده با IPv6 به نود می‌دهد (REALITY روی پورت خودش)، و دانلود از Cloudflare می‌آید. با اینترنت فقط IPv4 هم کار می‌کند و سرور ایران فقط تکه کوچک آپلود را می‌برد. نود هر دو تکه را در یک اینباند XHTTP جواب می‌دهد، پس کاربران، مصرف، حجم، WARP و کشورهای Psiphon همان می‌مانند و لینک‌های معمولی CDN هم کار می‌کنند. دکمه تست در آپلود و رله را هم چک می‌کند. ایجنت نود 0.5.5 لازم است (پنل خودش به‌روز می‌کند).

**تغییرات v0.5.4**
- **اینباند دانلود مستقیم (XHTTP + REALITY، بدون Cloudflare):** پریست جدید «XHTTP Reality · دانلود مستقیم از نود». آپلود کاربر به سرور ایران می‌رود و سرور ایران آن را دست‌نخورده با IPv6 به نود می‌دهد؛ دانلود مستقیم از IPv6 نود می‌آید (`downloadSettings` در لینک). پس تقریباً هیچ ترافیکی از سرور ایران رد نمی‌شود و دامنه هم لازم نیست. پورت روی سرور ایران و نود یکی است و نود آن را در فایروالش باز می‌کند. خروجی، WARP، کشورهای Psiphon، حجم و مصرف مثل اینباند CDN کار می‌کنند. اینترنت کاربر برای دانلود باید IPv6 داشته باشد (بیشتر اینترنت‌های همراه دارند)؛ لینک‌های معمولی برای بقیه می‌مانند. دکمه تست ایجنت، Xray نود، پورت از سرور ایران و رله را چک می‌کند. ایجنت نود 0.5.4 لازم است (پنل خودش به‌روز می‌کند).

**تغییرات v0.5.3**
- **تنظیمات کلاینت برای هر اینباند:** در «ویرایش» بخش جدیدی هست که مشخص می‌کند چه چیزی در لینک و سابسکریپشن کاربران برود: اثر انگشت TLS، ALPN، حالت XHTTP، xmux (تعداد اتصال، مثلاً 4-6) و پورت لینک. هر چه SixSpeed بهترین پیدا کرد را آنجا بگذارید. سرور تغییری نمی‌کند. WebSocket همیشه http/1.1 می‌گیرد. پورت دیگر کلودفلر در لینک (مثلاً 443) به Origin Rule در Cloudflare نیاز دارد که آن را به پورت اینباند بفرستد. Fragment در لینک جا نمی‌شود؛ در برنامه کاربر روشنش کنید.

**تغییرات v0.5.2**
- **رفع مشکل Xray 26.12.22 روی نود (مهم):** Xray جدید شکل قدیمی `servers` خروجی SOCKS را نمی‌خواند و نودی که کشورهای Psiphon داشت Xray‌اش بالا نمی‌آمد. حالا شکل جدید نوشته می‌شود (Xray 25.10 به بعد؛ نسخه قدیمی‌تر همان شکل قبلی).
- **کشورها روی اینباند CDN:** اینباند CDN با خروجی WARP حالا کشورهای Psiphon نود را هم می‌گیرد (برای هر کشور یک لینک اضافه «🇩🇪 DE - نام»، با اولین آدرس لینک).
- **ویرایش اینباند:** روی هر کارت دکمه «ویرایش»: نام، پورت و مسیر؛ برای اینباند CDN دامنه، آدرس‌های لینک و گواهی جدید هم. اگر پورت جدید روی نود جواب ندهد، همان قبلی برمی‌گردد.
- **تست اینباند CDN:** ایجنت نود، Xray نود، اینکه چه برنامه‌ای پورت را روی نود گرفته، جواب دادن پورت از بیرون، رد شدن دامنه از Cloudflare (ابر نارنجی) رسیدن Cloudflare به نود (با توضیح خطاهای 52x) و WARP نود برای IPv4 را چک می‌کند.

**تغییرات v0.5.1**
- **اینباند CDN خودش پورت انتخاب می‌کند:** پورت را خالی بگذارید؛ نود می‌گوید کدام پورت‌های HTTPS کلودفلر (443، 2053، 2083، 2087، 2096، 8443) رویش آزادند و SixRay اولین آزاد را برمی‌دارد.
- نود پورت CDN را در فایروال خودش باز می‌کند (ufw، firewalld یا ip6tables؛ قانون ip6tables با هر بار روشن شدن دوباره گذاشته می‌شود).
- بعد از ساخت اینباند CDN، پنل از سرور ایران با IPv6 چک می‌کند پورت از بیرون جواب TLS می‌دهد. در حالت خودکار اگر جواب نداد سراغ پورت آزاد بعدی می‌رود؛ اگر هیچ‌کدام (یا پورتی که خودتان دادید) جواب نداد، هشدار می‌دهد که فایروال ابری دیتاسنتر جلویش را گرفته.
- ایجنت نود 0.5.1 لازم است (پنل خودش به‌روز می‌کند).

**تغییرات v0.5.0**
- **رفع مشکل Xray 26.12.22 (مهم):** نسخه 26.12.22 (منتشرشده ۲۰۲۶-۱۲-۲۳) دیگر شکل قدیمی `vnext` را در خروجی VLESS نمی‌خواند و Xray سرور ایران با آن بالا نمی‌آمد. SixRay حالا شکل جدید (تخت) را می‌نویسد (Xray 25.9 به بعد)؛ برای Xray قدیمی‌تر از 25.9 همان شکل قبلی.
- **اینباند CDN (کلودفلر → نود):** نوع جدیدی که روی خود نود اجرا می‌شود: کاربر → Cloudflare (آی‌پی تمیز، دامنه شما) → نود با IPv6 → اینترنت. هیچ ترافیکی از سرور ایران رد نمی‌شود و کاربر فقط-IPv4 هم به نود فقط-IPv6 می‌رسد. VLESS + XHTTP + TLS (REALITY از CDN رد نمی‌شود) روی یکی از پورت‌های HTTPS کلودفلر (443، 2053، 2083، 2087، 2096، 8443).
  - در Cloudflare: رکورد AAAA یک (زیر)دامنه به IPv6 نود با ابر نارنجی؛ حالت SSL/TLS روی Full (strict)؛ از SSL/TLS → Origin Server → Create certificate گواهی بسازید و گواهی و کلید را در فرم اینباند بگذارید.
  - آدرس‌های لینک: آی‌پی‌های تمیز Cloudflare (برای هر کدام یک لینک) یا خالی برای خود دامنه. بعداً هم از «تنظیمات CDN» عوض می‌شوند.
  - کاربر، حجم و انقضا در پنل می‌ماند: نود کاربران فعال را می‌گیرد (و هر بار تغییر کنند دوباره) و پنل هر دقیقه مصرفشان را از نود می‌خواند (در نمودار مصرف SixRay هم هست). خروجی روی نود: IPv6 مستقیم + IPv4 از WARP یا فقط IPv6. کشورهای Psiphon فعلاً روی اینباند CDN نیستند.
  - ایجنت نود 0.5.0 لازم است؛ پنل با ساخت اولین اینباند CDN خودش ایجنت را به‌روز می‌کند.

**تغییرات v0.4.1**
- **شمارش دقیق‌تر مصرف سرور:** فقط کارت‌های شبکه واقعی سرور شمرده می‌شوند. تونل‌ها با هر اسمی (6to4/sit مثل `6to4tun_IR` یا `he-ipv6`، GRE، WireGuard/WARP)، بریج‌ها، VLANها و لینک کانتینرها دیگر روی کارت شبکه‌ای که ترافیک از آن خارج می‌شود اضافه نمی‌شوند. علامت ? روی نمودار توضیح می‌دهد که سرور واسط هر بایت کاربر را دو بار می‌بیند (ورود، بعد خروج به نود)، پس مصرف کل سرور حدوداً دو برابر مصرف کاربران است.
- **مصرف روزانه SixRay:** نمودار دوم در داشبورد با دانلود و آپلود کاربران SixRay از طریق Xray خود SixRay، هر بایت یک بار (با لینک‌های کشور)، روزانه برای ۷ روز یا یک ماه (۶۲ روز در `/etc/sixray/usage-daily.json`). شمارش از بعد از همین به‌روزرسانی شروع می‌شود.

**تغییرات v0.4.0**
- **فولدر کاربران:** در تب کاربران اول کاربران خودتان، بعد فولدر **📦 ساب‌مستر** برای کاربرانی که ساب‌مستر ساخته و فولدر **🧪 تست رایگان** برای تست‌ها (`sm-t-…`). فولدرها پیش‌فرض بسته‌اند و باز یا بسته بودنشان یادش می‌ماند؛ روی هر فولدر تعداد و مجموع مصرف نوشته شده.
- **دسته‌بندی وضعیت داخل فولدرها:** 🟢 فعال · 🟡 نزدیک تمام شدن (۳ روز یا ۱۰٪ حجم مانده) · ⏸ متوقف · 🔴 تمام‌شده.
- **جستجو و فیلتر ماه:** جستجوی نام و فیلتر ماه (ساخته‌شده در / انقضا در؛ در حالت فارسی با تقویم شمسی) روی همه کاربران کار می‌کند و فولدرهای مرتبط را باز می‌کند. متن جستجو با به‌روزرسانی خودکار لیست پاک نمی‌شود.
- نام کاربر ساب‌مستر در فرم ویرایش فقط‌خواندنی است. در ساب‌مستر و پروتکل نود چیزی عوض نشده.

**تغییرات v0.3.1**
- **ساب‌مستر فقط به کلاینت‌های خودش دست می‌زند.** کلاینتی که ساب‌مستر می‌سازد علامت ساب‌مستر می‌خورد و ساب‌مستر دیگر نمی‌تواند کلاینتی را که در خود SixRay ساخته شده ببیند، تغییر دهد، متوقف یا حذف کند، حتی اگر نامش با `sm-` شروع شود. کلاینت‌هایی که نسخه v0.3.0 ساخته خودکار شناخته می‌شوند. در پنل، نام کلاینت جدید نمی‌تواند با `sm-` شروع شود (مخصوص ساب‌مستر) و نام کلاینت ساب‌مستر قابل تغییر نیست (ساب‌مستر آن را با نامش پیدا می‌کند)؛ بقیه تنظیماتش مثل قبل قابل ویرایش است.

**تغییرات v0.3.0**
- **نود ساب‌مستر:** داشبورد ← ساب‌مستر: کد اتصال را از ساب‌مستر (نودها ← افزودن) وارد کنید و اینباندهایی را که ساب‌مستر اجازه استفاده دارد تیک بزنید. ساب‌مستر فقط کلاینت‌های `sm-…` را روی همان اینباندها می‌سازد، تمدید، متوقف و حذف می‌کند (با لینک کشورها)؛ چیز دیگری از SixRay را نمی‌بیند و تغییر نمی‌دهد. محدودیت حجم و انقضا را خود SixRay اعمال می‌کند. اتصال از سمت SixRay به ساب‌مستر است، پس ساب‌مستر می‌تواند روی همین سرور یا سرور دیگری باشد.

**تغییرات v0.2.3**
- **ظاهر جدید مثل XRay One:** همان تم‌های XRay One (کلاسیک، X1 طلایی، X1 بنفش، X1 نعنایی؛ خودکار / روشن / تاریک / مشکی؛ کنتراست بالا) با دکمه ◐، فونت وزیرمتن، انتخاب زبان (English / فارسی، راست‌به‌چپ) و منوی پایین در موبایل. ترتیب منو مثل XRay One: داشبورد · اینباندها · کاربران · نودها. تم و زبان در همان مرورگر می‌ماند.
- **داشبورد:** وضعیت و نسخه Xray، نسخه SixRay، کاربران (اینباندها، آنلاین)، ترافیک کل؛ خلاصه نودها، WARP و کشورها؛ وضعیت سرور: CPU / RAM / Swap / دیسک با نمودار زنده، آپتایم، لود، اتصال‌های TCP/UDP، IPv4/IPv6 و سیستم‌عامل؛ نمودار سرعت لحظه‌ای شبکه؛ مصرف روزانه سرور (۷ روز / ماه، ۶۲ روز در `/etc/sixray/traffic-daily.json`). همه از `/proc`، بدون وابستگی جدید. بقیه امکانات مثل قبل است.

**تغییرات v0.2.2**
- **کشورها روی نود فقط-IPv6 کار می‌کنند.** warp-plus حذف شد؛ تونل WARP خودش روی نود واقعی فقط-IPv6 وصل نمی‌شد (`connection test failed` و برای همه کشورها `connection refused`). حالا برای هر کشور **خود سایفون** (psiphon-tunnel-core، داخل همان فایل `sixray`، بدون دانلود اضافه) با سرویس `sixray-psiphon@XX.service`، پوشه داده جدا و پورت‌های آزاد SOCKS/HTTP اجرا می‌شود و از طریق یک اینباند SOCKS محلی در Xray نود به **همان WARP سالم نود** به سرورهایش وصل می‌شود. لینک‌ها (`🇩🇪 DE - نام اینباند`)، شمارش ترافیک و بستن UDP 443 مثل قبل است.
- **وضعیت واضح‌تر کشورها:** «سایفون در حال اتصال…» با مدت زمان، آخرین پیام سایفون، «الان سرور سایفون در XX نیست» یا «WARP این نود قطع است»، به جای `connection refused`.
- **به‌روزرسانی:** اگر نود کشور فعال داشته باشد، پنل خودش ایجنت قدیمی را به‌روز می‌کند (یا **به‌روزرسانی ایجنت** را بزنید). ایجنت جدید سرویس‌های قدیمی `sixray-cfon@XX`، فایل warp-plus و داده‌هایش را پاک می‌کند.

**تغییرات v0.2.1**
- **SSL: آزاد کردن پورت 80 از هر برنامه‌ای.** گرفتن و تمدید خودکار Let's Encrypt (گزینه ۱ منوی SSL) برنامه‌ای را که پورت TCP 80 را (IPv4 و IPv6) گرفته پیدا می‌کند و سرویس systemd یا کانتینر docker آن را تشخیص می‌دهد؛ از جمله Xrayهای دیگر مثل XRay One (`xray-one-agent.service` که 80 و 443 را دارد)، `xray.service`، nginx، پنل‌ها و docker. آن را متوقف می‌کند، گواهی را با HTTP-01 می‌گیرد و **همیشه دوباره روشنش می‌کند** (حتی در صورت خطا یا Ctrl-C) و فعال بودنش را بررسی می‌کند؛ قطعی فقط چند ثانیه است و همه مراحل چاپ می‌شود. SSH هرگز متوقف نمی‌شود و پنل خود SixRay فقط پورتش را موقتاً آزاد می‌کند. اگر nginx همان دامنه را سرو کند مثل قبل از webroot استفاده می‌شود (بدون قطعی). اگر برنامه سرویس یا کانتینر نباشد، TLS-ALPN-01 روی 443 (با همین روش آزادسازی). به فایل‌ها و کانفیگ برنامه‌های دیگر دست زده نمی‌شود. اگر تمدید نشد ۶ ساعت بعد دوباره تلاش می‌شود.

**تغییرات v0.2.0**
- **خروجی هر اینباند:** «IPv6 مستقیم + IPv4 از WARP» (پیش‌فرض؛ اینباندهای قبلی همین می‌مانند) یا «فقط IPv6» (سایت‌های فقط-IPv4 بسته). روی همان پورت لینک نود.
- **کشورها (سایفون):** در کارت نود کشورها را تیک بزنید (۳۱ کشور). برای هر کشور یک سایفون روی نود اجرا می‌شود (داخل خود `sixray`، از طریق WARP نود؛ تا v0.2.1 با warp-plus) و برای هر اینباندِ WARP آن نود لینک اضافه با نام `🇩🇪 DE - نام اینباند` در اشتراک هر کاربر و اشتراک همه کانفیگ‌ها ساخته می‌شود. وضعیت، IP خروجی، کشور دیده‌شده و دکمه تست برای هر کشور در کارت نود است. سایفون از WARP معمولی کندتر است و QUIC (UDP 443) در این مسیرها بسته است. ترافیک لینک‌های کشور به حساب همان کاربر است. با برداشتن تیک، کشور خاموش و لینک‌هایش حذف می‌شود.
- **رفع مشکل مسیریابی نود:** در v0.1.x همه دامنه‌ها از WARP خارج می‌شدند. حالا سایتی که IPv6 دارد واقعاً مستقیم از IPv6 نود خارج می‌شود و فقط سایت‌های فقط-IPv4 از WARP؛ پس برای خیلی از سایت‌ها IP خروجی به IPv6 نود تغییر می‌کند. برای این کار ایجنت باید 0.2.0 باشد: روی هر نود **به‌روزرسانی ایجنت** را بزنید (اگر فقط-IPv6 یا کشور را روی نودی فعال کنید، پنل خودش ایجنت قدیمی را به‌روز می‌کند).
- **SSL مثل XRay One:** گرفتن و تمدید Let's Encrypt بدون سؤال: نشان می‌دهد چه برنامه‌ای پورت 80 را گرفته؛ اگر nginx همان دامنه را سرو می‌کند از webroot استفاده می‌کند؛ وگرنه آن سرویس را حدود یک دقیقه متوقف و همیشه دوباره روشن می‌کند (هرگز xray، x-ui و پنل‌های دیگر، docker، ssh یا خود SixRay را متوقف نمی‌کند؛ در v0.2.1 تغییر کرد)؛ در غیر این صورت اگر 443 آزاد باشد از TLS-ALPN-01 استفاده می‌کند. پورت در ufw/firewalld/iptables موقتاً باز و بعد بسته می‌شود. هرگز گواهی self-signed ساخته نمی‌شود.
