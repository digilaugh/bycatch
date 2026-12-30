# How to read the log

Every connection produces one or more JSON objects, one per line, in
`logs/bycatch.log`. One line is one thing that happened. That is the whole format.

```json
{"ts": "2026-12-30T06:11:15+00:00", "service": "ftp", "event": "credentials", "src_ip": "127.0.0.7", "src_port": 53831, "message": "login ftp:ftp", "username": "ftp", "password": "ftp"}
```

## The fields that are always there

| Field | Meaning |
|---|---|
| `ts` | When it happened, UTC, ISO 8601. Your machine's local time may differ. |
| `service` | Which bait saw it: `ssh`, `http`, `telnet` or `ftp`. |
| `event` | What kind of thing it was. See the table below. |
| `src_ip` | The address that connected. This is the interesting one. |
| `src_port` | The port on their side. It changes every time; useful only to tell two connections apart. |
| `message` | A one-line human summary, the same text you see on the console. |

## Events

| Event | Service | What it means |
|---|---|---|
| `connect` | any | A connection that closed without saying anything useful. Port scanners do this constantly. |
| `banner` | ssh | The client told us which SSH client it is. `SSH-2.0-libssh2_1.11.0` is a scripted scanner; `SSH-2.0-PuTTY_Release_0.78` is a person at a keyboard. |
| `handshake` | ssh | Bytes of key exchange arrived after the banner. We count them and close. Nothing here is readable. |
| `request` | http | Method, path and user agent. One per request. |
| `probe` | http | The path matched something only a scanner asks for (`/.env`, `/.git`, `wp-login`, `phpmyadmin`, ...). |
| `credentials` | http, telnet, ftp | A username and a password, in the `username` and `password` fields. |
| `error` | any | A bug or an unexpected condition in the bait. Rare; worth reporting. |

Extra fields appear when they are known: `method`, `path`, `user_agent`, `host`,
`username`, `password`, `client_version`, `bytes_received`, `matched`.

## The questions people actually ask

The built-in report covers the first pass. These are for the rest. They need `jq`,
which is in every Linux package manager.

Who keeps coming back?

```bash
jq -r '.src_ip' logs/bycatch.log | sort | uniq -c | sort -rn | head
```

Every password anyone tried, most common first:

```bash
jq -r 'select(.password) | .password' logs/bycatch.log | sort | uniq -c | sort -rn
```

What did they try to POST to the login form?

```bash
jq -r 'select(.service=="http" and .event=="credentials") | "\(.src_ip) \(.username):\(.password)"' logs/bycatch.log
```

What were they looking for on the web server?

```bash
jq -r 'select(.event=="probe") | .path' logs/bycatch.log | sort | uniq -c | sort -rn
```

Which SSH clients showed up, and how often?

```bash
jq -r 'select(.client_version) | .client_version' logs/bycatch.log | sort | uniq -c | sort -rn
```

Everything one address did, in order:

```bash
jq -c 'select(.src_ip=="203.0.113.7")' logs/bycatch.log
```

A one-screen timeline of the last hour:

```bash
jq -r 'select(.ts > "2026-12-30T05:00:00") | "\(.ts[11:19]) \(.service) \(.src_ip) \(.message)"' logs/bycatch.log | tail -40
```

## What to do with an address

Nothing automatic. That is on purpose, because "block this forever" is how people
end up blocking a shared address and losing a customer, a school or a whole ISP
range.

A reasonable order:

1. Look it up before you act on it: `whois 203.0.113.7`. Home connections, cloud
   ranges and Tor exits are all different situations.
2. If it is a cloud or VPS address hitting you in volume, blocking it is cheap and
   usually harmless: `sudo ufw deny from 203.0.113.7`.
3. If it is a residential address, it may be a compromised machine belonging to
   someone who has no idea. Blocking is still fine; publishing a "hacker caught"
   post is not.
4. Never scan it back, log into it, or "return the favour". See
   [is-it-legal.md](is-it-legal.md).

## Housekeeping

- The log is append-only and grows with every connection. On a public address that
  can be tens of MB a day. Rotate it or delete it when you are done with a run.
- Keep it at mode `0600`, which bycatch does by default. It contains other
  people's credentials and addresses, and that is personal data in a lot of places.
- Do not commit it to git. `.gitignore` already excludes `logs/`.
- If you want to publish what you caught, publish counts and trends, not raw
  credential lists with IPs attached.
