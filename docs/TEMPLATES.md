# Writing a template

A template is one check in a YAML file. Several can share a file, separated by `---`.
All built-in checks use this same format: see [templates/builtin](../templates/builtin).

```yaml
format: 1
id: redis-too-old                 # lower case letters, digits and '-'
info:
  name: Redis is too old
  severity: medium                # info, low, medium, high, critical
  safety: safe                    # safe, or intrusive (runs only with --intrusive)
  certainty: confirmed            # confirmed (default), likely, possible
  description: What is wrong.
  fix: What to do.
requires:
  service: [redis]                # or [any]
  tls: false                      # true: only when the service offers TLS
  # login: linux                  # only after a login: linux, windows or domain
match: { fact: service.version, version_below: "7.2" }
evidence: [service.version]
tests:
  - { facts: { service.version: "6.2" }, expect: fires }
  - { facts: { service.version: "8.0" }, expect: silent }
```

Check it, then use it:

```bash
porthound templates test my-checks/
```

```bash
porthound scan 10.0.0.5:6379 --templates my-checks/
```

Every template needs a test that fires and one that stays silent. A template that fails
its own tests is refused.

## Facts

PortHound collects facts before templates run, such as `smb.signing_required`,
`ssh.weak_ciphers`, `tls.versions` or `net.public`. To see all of them for a service,
scan it with `-f json` and look at `facts`.

## Conditions

| Condition | True when |
|---|---|
| `equals` | the value is exactly this |
| `contains` | a list has this item, or text has this part |
| `matches` | the text matches this pattern |
| `at_least`, `below` | number comparison |
| `version_at_least`, `version_below` | version comparison |
| `not_empty` | `true`: has content; `false`: is empty |

Combine them with `all`, `any` and `not`.

If a fact is missing, the result is **unknown**, not false. The report then says what
was not known.

## Steps

Steps ask the service something more. Each result becomes a fact named after the step's
`id`. A value in `{{ }}` is replaced by a fact.

| Step | Gives |
|---|---|
| `!http { id: r, path: /status }` | `r.status`, `r.body`, `r.header.NAME` |
| `!ldap { id: r, base: "...", filter: "(a=b)", limit: 5 }` | `r.code`, `r.count`, `r.names` |
| `!redis { id: r, command: [INFO, server] }` | `r.ok`, `r.reply` |
| `!tcp { id: r, send: "stats\r\n" }` or `send_hex: "00ff"` | `r.text`, `r.hex`, `r.length` |

Templates cannot run programs, and they can contact only the port being checked.
HTTP methods other than GET, HEAD and OPTIONS, and Redis commands that are not
read-only, need `safety: intrusive`. PortHound cannot judge raw `!tcp` data, so read
templates from others before you use them.
