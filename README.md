# SixRay

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/sahand363/sixray/main/install.sh)
```

Run it as root on the **Iran (main) server**. It asks nothing, installs the panel and **SixRay's own Xray core**, prints the panel address and login, and opens the SSH menu (`sixray` any time later).

**Own Xray, coexists with other Xray installs.** SixRay runs its own independent Xray on the Iran server: binary `/usr/local/share/sixray/xray` (+ `geoip.dat`/`geosite.dat`), config `/etc/sixray/xray/config.json`, unit `sixray-xray.service`, service user `sixray-xray`. It never reads, replaces, stops or restarts `/usr/local/bin/xray`, `/usr/local/etc/xray/config.json`, `xray.service` or any other Xray process, so it runs next to XRay One, Muse99, x-ui or any other Xray on the same server (ports in use by any other process are never picked). The core is downloaded by SixRay itself from the XTLS GitHub releases with a SHA256 check (no XTLS install script). If GitHub is blocked, use a mirror or a local zip: `SIXRAY_XRAY_URL=<zip url or path> bash install.sh`, or later `sixray install-xray --url <zip url or path>`. If the download fails and another Xray is already on the server, SixRay copies that binary into its own folder (the original is not changed). "Update Xray core" in the menu and panel updates only SixRay's own Xray; uninstall removes only SixRay's own files, unit and user.

**English.** SixRay is a small standalone panel for this path:
`client → Iran server (IPv4 + IPv6) → IPv6 → foreign node with only IPv6 → IPv6 sites directly, all IPv4 via Cloudflare WARP → internet`.
The Iran server talks to each node over IPv6 only (VLESS Reality, optional XHTTP). It installs nodes itself over SSH (it uploads `sixray` and `xray`, the node needs no GitHub), or with a one-line join command that downloads from the Iran panel over IPv6.
On the node, Xray's built-in WireGuard outbound reaches WARP over IPv6 and DNS uses IPv6 resolvers.
**IPv6-only test mode:** to test on a server that also has IPv4, turn it on when you add the node, in the node card, or with `sixray node ipv4-block on|off`. It blocks new outgoing IPv4 on the node (loopback and your existing IPv4 SSH session keep working), stays on after reboot, and turns off completely. The node uses IPv6 only for everything whether or not this mode is on.

**فارسی.** SixRay یک پنل سبک و مستقل برای این مسیر است:
`کاربر ← سرور ایران (IPv4 و IPv6) ← IPv6 ← سرور خارج که فقط IPv6 دارد ← سایت‌های IPv6 مستقیم و همه IPv4 از طریق WARP ← اینترنت`.
SixRay روی سرور ایران Xray مستقل خودش را اجرا می‌کند (`/usr/local/share/sixray/xray`، کانفیگ `/etc/sixray/xray/config.json`، سرویس `sixray-xray.service`) و به `xray.service` یا هر Xray دیگری (XRay One، Muse99، x-ui و…) دست نمی‌زند، پس کنار آن‌ها کار می‌کند. هسته را خودش از ریلیزهای XTLS با بررسی SHA256 دانلود می‌کند؛ اگر GitHub در دسترس نبود: `sixray install-xray --url <آدرس یا مسیر zip>`.
ارتباط ایران با نود فقط روی IPv6 است (VLESS Reality و در صورت نیاز XHTTP). نصب نود یا با SSH انجام می‌شود (سرور ایران خودش `sixray` و `xray` را آپلود می‌کند و نود به GitHub نیاز ندارد) یا با یک دستور یک‌خطی که فایل‌ها را روی IPv6 از خود پنل ایران دانلود می‌کند.
**حالت تست فقط-IPv6:** برای تست روی سروری که IPv4 هم دارد، این حالت را هنگام افزودن نود، در کارت نود یا با `sixray node ipv4-block on|off` روشن کنید. اتصال‌های جدید IPv4 خروجی روی نود بسته می‌شوند (SSH فعلی شما روی IPv4 قطع نمی‌شود)، بعد از ریبوت می‌ماند و کامل خاموش می‌شود.
