# bycatch

[![tests](https://github.com/digilaugh/bycatch/actions/workflows/tests.yml/badge.svg)](https://github.com/digilaugh/bycatch/actions/workflows/tests.yml)
[![python](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)
[![dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)](#requirements)
[![license](https://img.shields.io/badge/license-MIT-green)](LICENSE)

A honeypot that fits in your head: four small baits (SSH, HTTP, Telnet, FTP) that
record who connects and what they try, plus a `report` command that tells you what
the log actually means.

Almost every honeypot project answers "how do I collect attacks". Very few answer
the next question, "I have the log, now what". bycatch is built for that second
question, and it is small enough to read in one sitting: one file, standard library
only, no Docker, no database, no config file, no dashboard to learn.

> **Why the name.** Bycatch is what a fishing net hauls up that nobody was trying
> to catch. Everything a honeypot records is bycatch: traffic nobody wanted, kept
> because it is worth looking at. This tool exists to make that pile readable.

```
$ python3 bycatch.py
bycatch 1.0.0 - 4 baits listening
  ssh     127.0.0.1:2222
  http    127.0.0.1:8080
  telnet  127.0.0.1:2323
  ftp     127.0.0.1:2121
logging to /home/you/bycatch/logs/bycatch.log (mode 600). Ctrl-C to stop.

06:12:53 ssh       127.0.0.2:40647       SSH-2.0-libssh2_1.11.0
06:12:53 ssh       127.0.0.2:40647       45 bytes of key exchange, then closed
06:12:53 ssh       127.0.0.3:55343       SSH-2.0-Go
06:12:54 ssh       127.0.0.3:55343       45 bytes of key exchange, then closed
06:12:54 ssh       127.0.0.2:55937       SSH-2.0-PuTTY_Release_0.78
06:12:54 ssh       127.0.0.2:55937       45 bytes of key exchange, then closed
06:12:54 http      127.0.0.4:41773       GET /.env
06:12:54 http      127.0.0.4:41773       looking for .env
06:12:54 http      127.0.0.4:40045       GET /wp-login.php
06:12:54 http      127.0.0.4:40045       looking for wp-login
06:12:54 http      127.0.0.5:57337       GET /admin
06:12:54 http      127.0.0.5:57337       looking for admin
06:12:54 http      127.0.0.5:56895       POST /login
06:12:54 http      127.0.0.5:56895       login admin:admin123
06:12:54 telnet    127.0.0.6:44229       login root:123456
06:12:54 telnet    127.0.0.6:48205       login admin:admin
06:12:54 ftp       127.0.0.7:38161       login ftp:ftp
06:12:54 ftp       127.0.0.2:44357       login root:toor

stopped. 18 events from 6 addresses in 1s
  by service: http 8, ssh 6, telnet 2, ftp 2
  credential attempts: 5
  top sources: 127.0.0.2 (5), 127.0.0.4 (4), 127.0.0.5 (4)
```

That is a real capture, not a mock-up: the demo clients came from loopback
addresses on one laptop. On a real network the addresses are the interesting part.

## Quickstart

Requires Python 3.10 or newer. Nothing else.

```bash
git clone https://github.com/digilaugh/bycatch.git
cd bycatch
python3 bycatch.py
```

In a second terminal, knock on the door:

```bash
curl http://127.0.0.1:8080/wp-login.php
curl -d 'username=admin&password=admin' http://127.0.0.1:8080/login
```

Stop with Ctrl-C. Then read what you caught:

```bash
python3 bycatch.py report
```

That is the whole workflow. Nothing to install, nothing to configure, no service to
leave running, and nothing listening on anything but 127.0.0.1 unless you ask for it.

If a port is already busy on your machine, move one:

```bash
python3 bycatch.py --ports http=8081
```

## The report

```
$ python3 bycatch.py report
bycatch report
  log      logs/bycatch.log
  window   2026-12-30 06:12:53 -> 2026-12-30 06:12:54 (1s)
  events   18   http 8  ssh 6  telnet 2  ftp 2

  sources  6 unique addresses
      5 events  127.0.0.2        06:12:53 -> 06:12:54
      4 events  127.0.0.4        06:12:54 -> 06:12:54
      4 events  127.0.0.5        06:12:54 -> 06:12:54
      2 events  127.0.0.3        06:12:53 -> 06:12:54
      2 events  127.0.0.6        06:12:54 -> 06:12:54

  what they tried
    usernames    admin (2), root (2), ftp (1)
    passwords    admin123 (1), 123456 (1), admin (1), ftp (1), toor (1)
    http paths   /.env (1), /wp-login.php (1), /admin (1), /login (1)
    user agents  Go-http-client/1.1 (2), curl/8.5.0 (2)
    ssh clients  SSH-2.0-libssh2_1.11.0 (1), SSH-2.0-Go (1), SSH-2.0-PuTTY_Release_0.78 (1)

  credential attempts: 5
    06:12:54  127.0.0.5       http   admin:admin123
    06:12:54  127.0.0.6       telnet root:123456
    06:12:54  127.0.0.6       telnet admin:admin
    06:12:54  127.0.0.7       ftp    ftp:ftp
    06:12:54  127.0.0.2       ftp    root:toor

  raw log: logs/bycatch.log
```

The numbers to look at first, in the order they usually matter:

1. **Which addresses came back more than once.** A repeat visitor is a bot or a
   person working through a list, not a one-off scan.
2. **The usernames and passwords.** `root:123456` is the internet's most common
   pair. If your own login looks like one of these, change it today.
3. **The HTTP paths.** `/.env`, `/.git`, `/wp-login.php` are requests for files
   that should not be on a public server. That list is a free checklist for yours.
4. **The SSH client strings and user agents.** They tell you which tool was used.
   `libssh2` is usually a mass scanner, `PuTTY_Release` is usually a person.

`docs/how-to-read-the-log.md` goes through every field and gives the `jq` one-liners
for the questions this report does not answer.

## Why another honeypot

The good ones already exist and they are better than this at what they do:

| Project | What it is good at | Why you might still want bycatch |
|---|---|---|
| [Cowrie](https://github.com/cowrie/cowrie) | A real fake SSH/Telnet shell, captures commands and uploaded malware | Cowrie is a medium-interaction system with a config file, a Python dependency tree and its own log format. Read it in an afternoon? No. |
| [T-Pot](https://github.com/telekom-security/tpotce) | Twenty honeypots plus ELK plus dashboards, on a dedicated VM | It wants a VM, several GB of RAM and Docker. That is a weekend before your first packet. |
| [OpenCanary](https://github.com/thinkst/opencanary) | A polished, configurable, multi-protocol sensor | Installing it means pip, a config file and a daemon. Great tool, not a first tool. |
| [endlessh](https://github.com/skeeto/endlessh) | Wasting a scanner's time forever with an endless SSH banner | It is a tarpit, not a sensor: it does not tell you what was tried. |
| The dashboard-and-database projects | Graphs, MITRE mapping, Prometheus, SIEM export | If you cannot read the source, you cannot trust what it logged. Start smaller. |

bycatch sits at the other end: one file you can read end to end, one command to
start, one command to read the results, and a log format simple enough that you can
open it in `less` and understand every line. When you outgrow it, you will know
exactly which question it could not answer, and that is the right moment to move to
Cowrie or T-Pot.

## What it captures

| Bait | Default port | What it says | What you get |
|---|---|---|---|
| SSH | 2222 | `SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10` | The client's version string, and how many bytes of key exchange it sent |
| HTTP | 8080 | A plain login page, `Server: nginx/1.18.0` | Method, path, user agent, and any username/password posted to it |
| Telnet | 2323 | `Ubuntu 22.04.3 LTS` and a `login:` prompt | Username and password typed into it |
| FTP | 2121 | `220 (vsFTPd 3.0.5)` | Username and password, then `530 Login incorrect` |

Every event goes to two places: one line on the console while it happens, and one
JSON line in the log file.

```json
{"ts": "2026-12-30T06:12:54+00:00", "service": "http", "event": "request", "src_ip": "127.0.0.4", "src_port": 40045, "message": "GET /wp-login.php", "method": "GET", "path": "/wp-login.php", "user_agent": "curl/8.5.0", "host": "127.0.0.1:8081"}
{"ts": "2026-12-30T06:12:54+00:00", "service": "telnet", "event": "credentials", "src_ip": "127.0.0.6", "src_port": 44229, "message": "login root:123456", "username": "root", "password": "123456"}
```

## What it does not do

Being clear about this is the point, because a honeypot that pretends to be more
than it is gets people hurt.

- **No SSH passwords.** After the version exchange SSH is encrypted. A small
  honeypot can record the client string, not the login. Cowrie gets further by
  implementing the handshake and accepting the keys it is offered.
- **No shell.** Nobody gets a prompt on the SSH or FTP baits. The Telnet bait asks
  for a username and password, says "Login incorrect" and hangs up. There is no
  command to run and no filesystem to reach, because there is no filesystem.
- **No malware capture.** Nothing uploaded is stored. If you want samples, that is
  Dionaea or Cowrie's download handling.
- **No dashboard, no database, no alerts.** The log is a text file on purpose. If
  you want graphs, ship it to something that draws graphs.
- **No GeoIP, no blocklists, no automatic blocking.** The report tells you an
  address was rude; what you do about it is your decision, not the tool's.
- **No protection for your real services.** A honeypot is a decoy, not a firewall.

## Requirements

Python 3.10 or newer. Standard library only: `socket`, `threading`, `json`,
`argparse`, `urllib.parse`. No pip install, no Docker, no external service, no API
key, no database.

## Safety

The default is `127.0.0.1`, which means only your own machine can reach it. That is
deliberate. A honeypot is an intentionally vulnerable-looking service, so exposing
one badly is how people get owned.

What the code does to keep itself boring:

- Binds to loopback unless you pass `--bind` explicitly, and prints a warning when
  you do.
- Refuses privileged ports (below 1024) unless you pass `--allow-privileged`.
- Never executes anything a client sends. The HTTP bait parses a form body and
  writes it to a log. The FTP and Telnet baits read lines and answer with fixed
  strings.
- Caps what one client can make it do: 8 KB of headers, 4 KB of body, 512 bytes per
  line, a 15 second idle timeout, 64 connections at a time. Slow clients and floods
  get dropped instead of piling up.
- Writes the log with mode `0600` inside a `0700` directory, so other users on the
  box cannot read the credentials and addresses you collect.

If you do expose it, put it somewhere that is not your real network: a cheap VPS, a
spare Pi on its own VLAN, or a cloud instance you can throw away. Do not run it on
the same machine that holds anything you care about.

## Ethics and legality

Short version: run it on hardware you own or are allowed to use, do not retaliate,
and treat what you capture as personal data.

- **Ownership and consent.** On your own machine or a box you rent, you are a party
  to the connection and you may record it. On a network you do not own (school,
  employer, someone's wifi) you need permission first.
- **Entrapment is a law-enforcement concept.** It applies to police, not to a
  student running a decoy in their own lab.
- **Do not hack back.** Logging an address is defence. Scanning it, logging into it
  or "teaching them a lesson" is a crime in most countries, and it turns you from
  the victim into the attacker.
- **IP addresses and passwords are personal data** in the EU (GDPR) and under
  similar laws elsewhere, including Morocco's Law 09-08 on the protection of
  personal data. Keep the log only as long as you need it, keep it private, and do
  not publish other people's credentials.
- **Your ISP's terms** may forbid running servers on a home connection. Check
  before you expose anything.

`docs/is-it-legal.md` has the longer version, with the specific laws. None of this
is legal advice.

## Tests

The tests start real baits on real sockets on a free port and talk to them, so a
green run means the thing actually works, not just that the functions return
something.

```bash
python3 -m unittest discover -s tests -v
```

21 tests: banner and version capture, HTTP request logging, probe detection, posted
login capture, an oversized body being refused, Telnet and FTP credential capture,
log file permissions (`0600`), report aggregation, broken log lines being skipped,
the privileged-port refusal, and the default bind address being loopback. They run
on every push in GitHub Actions, on Python 3.10 through 3.13.

## Files

```
bycatch.py                    the whole honeypot, about 700 lines with comments
tests/test_bycatch.py         the tests
docs/how-to-read-the-log.md   every field, and the jq one-liners
docs/is-it-legal.md           the longer legality and ethics note
.github/workflows/tests.yml   runs the tests on every push
LICENSE                       MIT
```

## License

MIT. See [LICENSE](LICENSE).
