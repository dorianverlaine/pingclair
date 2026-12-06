# 🔐 Security policy

Pingclair terminates TLS, authenticates requests, and forwards traffic for
other people's applications. A defect here can remove a layer the operator
believes is protecting them, so security reports are treated as first-class
work rather than as a separate queue.

## 📬 Reporting a vulnerability

Report suspected vulnerabilities **privately**, through GitHub's private
vulnerability reporting:

1. Open the repository's [Security tab](https://github.com/dorianverlaine/pingclair/security).
2. Click **Report a vulnerability**.
3. Describe the problem, the configuration that triggers it, and the version.

Do not open a public issue, pull request, or discussion for a suspected
vulnerability. A public report starts the clock for everyone, including the
people who would use it, and removes the window in which a fix can be prepared.

## 🧰 What makes a report actionable

- The exact version (`pingclair version`), platform, and how it was built.
- The smallest Pingclairfile that reproduces the behaviour.
- A request/response transcript, or the precise sequence of steps.
- Whether this is a crash, an authentication or authorization bypass, a data
  leak, a request-smuggling primitive, or a correctness difference with a
  documented behaviour.

A clear reproduction is worth more than a severity label; if the two disagree,
the reproduction is what gets investigated.

## ⏱ What to expect

Pingclair is maintained by one person, so these are targets rather than a
contract:

- an acknowledgement within a few days;
- an initial assessment: severity, affected versions, and whether a fix is
  planned;
- a coordinated advisory and a patched release when the report is valid.

A report is never kept private indefinitely. The ceiling is 90 days from the
report, and the aim is to publish an advisory with the fix well before it.

## 🧭 Supported versions

Pingclair is pre-1.0, so maintainers support the newest release on each
maintained line:

| Line | Status | Fixes |
| --- | --- | --- |
| `0.2.x` | latest stable | yes, as patch releases |
| `0.3.0-alpha.x` | preview | yes; upgrade to the next alpha |
| older releases | unsupported | upgrade to a supported line |

`main` is development. A fix that exists there is not released until a tag is
cut, and the release notes state which behaviour changed.

## 📣 Disclosure and credit

A valid report is published as a GitHub security advisory (GHSA), with a CVE
requested when the impact warrants one. The advisory names the affected and
patched versions, and the fix ships in the same release. Reporters are credited
by name and link in the advisory unless they prefer to stay anonymous.

There is no bug bounty. The project can offer a fix, an advisory, and public
credit, not payment.

## 🎯 Scope

In scope:

- request handling on HTTP/1.1, HTTP/2, and HTTP/3;
- configuration parsing, validation, and reloads;
- TLS, certificate handling, and the internal CA;
- authentication and authorization handlers (`basic_auth`, `forward_auth`,
  `jwt`) and the admin API;
- static file serving, proxying, and FastCGI.

Out of scope:

- findings that require the attacker to already control the host, the
  configuration, or the upstream;
- deliberate, documented compatibility differences with Caddy or nginx;
- automated scanner output without a demonstrated impact;
- missing hardening that has no consequence for confidentiality, integrity, or
  availability in a default or documented configuration.

Please test only systems you own or are authorised to test, do not access other
people's data, and do not degrade service while researching. Good-faith
research on your own deployment is welcome, and this policy exists so that it
has somewhere to go.
