# SixRay

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/sahand363/sixray/main/install.sh)
```

Run it as root on the **Iran (main) server**. It asks nothing, installs the panel and the official Xray core, prints the panel address and login, and opens the SSH menu (`sixray` any time later).

**English.** SixRay is a small standalone panel for this path:
`client → Iran server (IPv4 + IPv6) → IPv6 → foreign node with only IPv6 → IPv6 sites directly, all IPv4 via Cloudflare WARP → internet`.
The Iran server talks to each node over IPv6 only (VLESS Reality, optional XHTTP). It installs nodes itself over SSH (it uploads `sixray` and `xray`, the node needs no GitHub), or with a one-line join command that downloads from the Iran panel over IPv6.
On the node, Xray's built-in WireGuard outbound reaches WARP over IPv6 and DNS uses IPv6 resolvers.
**IPv6-only test mode:** to test on a server that also has IPv4, turn it on when you add the node, in the node card, or with `sixray node ipv4-block on|off`. It blocks new outgoing IPv4 on the node (loopback and your existing IPv4 SSH session keep working), stays on after reboot, and turns off completely. The node uses IPv6 only for everything whether or not this mode is on.

**فارسی.** SixRay یک پنل سبک و مستقل برای این مسیر است:
`کاربر ← سرور ایران (IPv4 و IPv6) ← IPv6 ← سرور خارج که فقط IPv6 دارد ← سایت‌های IPv6 مستقیم و همه IPv4 از طریق WARP ← اینترنت`.
ارتباط ایران با نود فقط روی IPv6 است (VLESS Reality و در صورت نیاز XHTTP). نصب نود یا با SSH انجام می‌شود (سرور ایران خودش `sixray` و `xray` را آپلود می‌کند و نود به GitHub نیاز ندارد) یا با یک دستور یک‌خطی که فایل‌ها را روی IPv6 از خود پنل ایران دانلود می‌کند.
**حالت تست فقط-IPv6:** برای تست روی سروری که IPv4 هم دارد، این حالت را هنگام افزودن نود، در کارت نود یا با `sixray node ipv4-block on|off` روشن کنید. اتصال‌های جدید IPv4 خروجی روی نود بسته می‌شوند (SSH فعلی شما روی IPv4 قطع نمی‌شود)، بعد از ریبوت می‌ماند و کامل خاموش می‌شود.
