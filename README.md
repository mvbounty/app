# mvbounty

Bug bounty research and verified proof-of-concept reports.

Internal MergeVet bug bounty workbench: search the curated **Bug Patterns Bank**
(13,223 patterns) and **Security Patterns Bank** (22,440 patterns) locally,
track programs, render submission-ready reports, keep a submission ledger, and
talk to the MergeVet API. Later this moves into `mergevet/app` once proven.

## Requirements

- Node.js >= 20 (no npm dependencies)
- Bank data in `data/` (gitignored): run `npm run fetch-data`

## Quick start

```bash
npm run fetch-data          # pull/refresh Bug Bank + Security Bank into ./data
node src/cli.js stats       # counts per bank/language/category
node src/cli.js search "ssrf redirect metadata endpoint" --top 5
node src/cli.js search "innerHTML user input" --bank security --category xss
node src/cli.js search "sql injection string concat" --lang typescript
```

`search` is a hybrid retriever (hashed embedding cosine + weighted keyword
coverage − trap penalty), ported from `veriforgeai/sec-bank`. It loads both
banks into one index (~1 s cold, cached under `data/.cache/`) and filters by
bank, language, or category.

Bundled pattern packs under `packs/` extend the banks: `java-dotnet-ruby.jsonl`
(26 curated Java/.NET/Ruby patterns) and `claude-bughunter.jsonl` (572
disclosed-report pattern blocks extracted from
[elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter),
covering 48 web vulnerability classes and 633 unique cited HackerOne reports).
Regenerate the Claude-BugHunter pack from a source checkout with
`node scripts/extract-claude-bughunter.mjs --source imports/claude-bughunter`.

## Commands

### Banks

- `mvbounty search <query...> [--bank bug|security] [--lang go] [--category xss] [--top 10] [--min-score 0.3] [--json]`
- `mvbounty show <pattern-id> [--json]`
- `mvbounty stats [--categories] [--json]`
- `mvbounty scan <dir|file> [--lang go] [--category xss] [--bank bug|security|pack] [--top 25] [--per-file 3] [--min-score 0.25] [--max-files 300] [--exclude data,runbooks] [--out scan.json] [--json]`

`scan` is the deterministic, no-LLM pre-pass over a repo: it chunks each code
file into overlapping line windows, scores them against the curated banks with
the hybrid embedding + keyword signal, and prints `file:line` candidates
(`pattern id`, root cause, guard). Use it before `audit`/`prove`/`triage`.

### Programs (`programs/<slug>.json`)

```bash
node src/cli.js program add acme-cloud --name "Acme Cloud" --platform HackerOne \
  --url https://hackerone.com/acme --scope-in "*.acme.test,api.acme.test" \
  --scope-out "blog.acme.test"
node src/cli.js program list
node src/cli.js program show acme-cloud
```

### Reports (`templates/report.md`)

```bash
node src/cli.js report init idor-invoice --program acme-cloud   # writes reports/idor-invoice.json
# edit reports/idor-invoice.json, then:
node src/cli.js report render reports/idor-invoice.json --out reports/idor-invoice.md
```

The template covers Summary, Root cause, Steps to reproduce, Evidence, Impact,
Remediation, References, plus CVSS/CWE/metadata fields. Submission-oriented
templates omit internal fields (`Status`, `Bank patterns`). The HackerOne
template keeps `## Impact` for rendered reports; `hackerOneReportBody` strips
that section from `vulnerability_information` before POSTing because HackerOne
appends its own `## Impact` from the separate `impact` attribute (avoids
duplicate sections).

### Pre-submit quality gate

```bash
# standalone gate check (exit 1 on any fail)
mvbounty preflight reports/idor-invoice.json --platform hackerone --program acme-cloud \
  --team-handle acme --structured-scope-id 12345 --online
mvbounty preflight reports/idor-invoice.md --platform bugcrowd --program acme-cloud --json

# submit runs the gate automatically; --skip-gate bypasses it, --force submits despite fails
mvbounty submit reports/idor-invoice.json --platform hackerone --team-handle acme --dry-run
```

The gate (`src/presubmit.js`) checks: cleanliness (no `Status: draft`,
`Bank patterns`, `{{placeholder}}`, duplicate `## Impact`, missing title/impact;
HackerOne title ≤ 150 chars), scope (program `programs/<slug>.json` in/out
scope, including path-scoped GitHub source entries), duplicates (local reports
corpus + optional `--online` HackerOne Hacktivity/Keenable search), and
HackerOne `submission_eligibility` (identity verification, trial-report quota /
signal requirement, required asset/weakness) via
`GET /v1/hackers/programs/<handle>`. `--skip-checks cleanliness,duplicates`
selects checks to skip. With `--dry-run`, gate failures still print the request
body but set exit code 1.

### Triage bridge (finding → draft → ledger)

```bash
# MergeVet audit result (saved JSON) or a live job id -> draft JSON
node src/cli.js triage reports/audit-result.json --finding 0 --program acme \
  --out reports/idor.json --ai --ledger
node src/cli.js report from-audit audit-2a86... --finding <finding-id> --program acme \
  --out reports/idor.json --ai
node src/cli.js ai triage reports/findings.json --finding <finding-id> --out reports/idor.json
node src/cli.js ledger add --from-report reports/idor.json --status draft
```

`triage` deterministically builds a valid draft (title, asset, severity, CWE
heuristic, steps, evidence block, pattern hints); `--ai` additionally asks the
configured LLM (0G `deepseek-v4.1-flash-1214-abliterated`) for verdict,
severity/CVSS/CWE, summary, steps, impact, root cause, remediation and a
duplicate-check query. `--ledger` records the draft in `ledger.json`.

### Ledger (`ledger.json`)

```bash
node src/cli.js ledger add --program acme-cloud --title "IDOR in invoice API" \
  --asset api.acme.test --severity High --status submitted --report reports/idor-invoice.md
node src/cli.js ledger list
node src/cli.js ledger set sub-... --status paid --bounty 500
node src/cli.js ledger summary
node src/cli.js ledger add --from-report reports/idor.json --status draft
```

Statuses: `draft`, `submitted`, `triaged`, `duplicate`, `accepted`, `paid`, `rejected`.

### MergeVet API

Uses `MERGEVET_BASE_URL` (default `https://mergevet.com`) and `MERGEVET_API_KEY`
(required for audit/prove; open review needs no key). Flags `--base-url` and
`--api-key` override.

```bash
node src/cli.js api health
node src/cli.js api banks
node src/cli.js pr https://github.com/owner/repo/pull/123   # open review + poll
node src/cli.js pr ./change.diff [--no-wait] [--json]
MERGEVET_API_KEY=vf_live_... node src/cli.js audit ./target-repo --repo owner/repo
```

The client (`src/client.js`) also exposes `submitAudit`, `getAudit`,
`waitForAudit`, `proveFinding`, `provePatchLoop`, and `dedupeAdvisory`.

LLM helper (`src/llm.js`, OpenAI-compatible): `mvbounty ai <prompt...>` uses the
0G router model `deepseek-v4.1-flash-1214-abliterated` (env `LLM_BASE_URL`,
`LLM_MODEL`, `LLM_API_KEY`; falls back to `VERIFORGE_AI_MODEL_*`).

`.env` in the repo root is loaded automatically (mode 600, gitignored). Useful
variables: `MERGEVET_BASE_URL`, `MERGEVET_API_KEY`, `MERGEVET_TENANT`,
`FIRECRAWL_API_KEY`, `KEENABLE_API_KEY` / `KEENABLE_API_URL`, `E2B_API_KEY`,
`HACKERONE_API_USERNAME` / `HACKERONE_API_TOKEN`, `BUGCROWD_API_TOKEN`,
`MVBOUNTY_WEBHOOK_URL`.

### Bug bounty workflow (P0–P2)

```bash
# Scope + import + audit
mvbounty import https://github.com/owner/repo --ref main --out imports/target.json
mvbounty scope acme https://api.acme.test/v1/users
mvbounty audit https://github.com/owner/repo --repo owner/repo   # or a local dir
mvbounty prove <audit-job-id> <finding-id>

# Reports (CVSS 3.1 auto-score, platform templates) + submission
mvbounty cvss "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
mvbounty report init idor-invoice --program acme
mvbounty report render reports/idor-invoice.json --platform hackerone --out reports/idor-invoice.md
mvbounty submit reports/idor-invoice.json --platform hackerone --dry-run
mvbounty submit reports/idor-invoice.md --platform hackerone --team-handle acme

# Tracker
mvbounty ledger add --program acme --title "IDOR invoice" --severity High --status submitted
mvbounty ledger summary --by-program
mvbounty ledger export --format csv --out exports/ledger.csv

# Live replay with egress allowlist (curl / HAR)
mvbounty replay capture.har --program acme --out evidence/replay.md

# Recon
mvbounty recon subs acme.test
mvbounty recon crawl https://app.acme.test --program acme --out recon/acme.json
mvbounty recon crawl https://app.acme.test --provider firecrawl     # JS-heavy sites
mvbounty recon crawl https://app.acme.test --provider auto          # static, Firecrawl fallback if thin
mvbounty recon js bundle.js
mvbounty recon openapi openapi.json
mvbounty recon search "site:acme.test api docs" --provider keenable

# Duplicate check, IDOR, race, monitor, sandbox PoC
mvbounty dedupe reports/idor-invoice.json --corpus disclosures --online --provider auto  # local + HackerOne Hacktivity GraphQL + Keenable
mvbounty idor idor-config.json
mvbounty race race-config.json
mvbounty monitor snapshots/acme.json recon/acme.json
mvbounty monitor watch "acme.test new subdomain" --name acme-assets     # Keenable live monitor
mvbounty monitor list
mvbounty monitor check <monitor-id>
mvbounty poc ./poc.py --program acme                    # E2B + scope-derived egress allowlist
mvbounty poc ./poc.py --program acme --domain api.acme.test --allow-internet
mvbounty poc ./poc.py --program acme --env-file poc.env   # authenticated web exploit (cookies/tokens in protected env file)
mvbounty poc ./poc.py --program acme --env DEBUG=1        # non-sensitive ad-hoc env var
mvbounty submit reports/idor-invoice.json --platform hackerone \
  --credentials-file "/path/to/hackerone-creds" --dry-run

# Browser (CDP, system Chrome) + providers status
mvbounty browser https://app.acme.test --screenshot shot.png
mvbounty providers

# Local scanners (require semgrep / nuclei binaries; SEMGREP_BIN / NUCLEI_BIN override)
mvbounty semgrep ./target-repo --config p/security-audit --max-findings 100 --out recon/semgrep.json
mvbounty nuclei https://app.acme.test --program acme --templates http/technologies --severity high,critical --rate 5 --json
mvbounty nuclei targets.txt --program acme --header "X-Bug-Bounty: <username>" --out recon/nuclei.json
```

`mvbounty semgrep` normalizes Semgrep JSON (`ruleId`, `file`, `line`, severity, message, CWE, fingerprint, …).
`mvbounty nuclei` runs Nuclei JSONL, filters hits to `--program` scope, and normalizes findings (`templateId`, `matchedAt`, severity, CVSS/CWE, …). Both save normalized JSON via `--out`; their finding fields are tool-specific
(`ruleId`/`file`/`line` vs `templateId`/`matchedAt`), so map them before feeding `triage` directly.

Cloud providers (optional, all zero-dep HTTP adapters in `src/providers/`):
Firecrawl (scrape/map/crawl/search), Keenable (search + live monitors), E2B
(sandbox PoC execution with egress allowlist). Adapters read credentials from
env at call time; missing keys simply disable the provider.

Local state is gitignored: `programs/`, `reports/`, `imports/`, `recon/`,
`snapshots/`, `evidence/`, `ledger.json`, `runbooks/`.

## Data layout (gitignored)

```
data/
  bug-bank/*.json                 13,223 curated bug patterns (from veriforgeai/veriforge)
  bug-bank-entry.schema.json
  sec-bank/data/patterns.jsonl    22,440 curated security patterns (from veriforgeai/sec-bank)
  sec-bank/data/index.json        upstream embedding index (from VPS; optional)
  .cache/bug-bank-vectors.json    local sparse embedding cache (auto-built)
```

`data/` is gitignored because `mvbounty/app` is public while `veriforgeai/sec-bank`
is private. Local state (`programs/*.json`, `reports/*`, `ledger.json`) is also
gitignored until a report is ready to publish.

## Development

```bash
npm test          # node --test (bank tests skip when data/ is missing)
```

## Layout

```
src/embed.js        deterministic hashing embedding + sparse cosine
src/banks.js        load Bug/Security banks + packs, unified index, hybrid search
src/scan.js         deterministic repo scan -> file:line bank candidates (no LLM)
src/triage.js       MergeVet finding -> report draft -> LLM triage -> ledger input
src/client.js       MergeVet REST client (fetch, no deps)
src/programs.js     program scope store
src/report.js       report templates + draft helpers (CVSS auto-score, platforms)
src/ledger.js       submission ledger, per-program summary, CSV/Markdown export
src/bundle.js       pack a directory into an audit files[] bundle
src/repo-import.js  GitHub/local repo import (parse URLs, shallow clone)
src/cvss.js         CVSS 3.1 base score + severity
src/scope.js        scope matching + egress allowlist (wildcards, CIDR)
src/http-replay.js  curl/HAR parsing + scope-checked replay + evidence
src/recon.js        crt.sh subdomains, crawler, JS endpoints, OpenAPI/YAML
src/dedupe.js       local corpus similarity + Hacktivity best-effort + OSV wrapper
src/idor.js         two-account IDOR/BOLA comparison
src/race.js         concurrency race tester
src/monitor.js      asset snapshots + diff
src/crawl-auto.js   static crawl with Firecrawl fallback when thin
src/poc.js          E2B PoC execution with program scope egress allowlist
src/presubmit.js    pre-submit quality gate (cleanliness, scope, dedupe, H1 eligibility)
src/submit.js       HackerOne / Bugcrowd / webhook submission API (dry-run)
src/browser.js      headless Chrome via CDP (zero-dep)
src/terminal.js     terminal-safe output sanitizer (ANSI/OSC + C0/C1 controls)
src/packs.js        loader for extra pattern packs (Java/C#/Ruby + Claude-BugHunter)
src/providers/      optional Firecrawl, Keenable, E2B, Semgrep, Nuclei adapters (HTTP + local-binary)
src/runtime.js      program argument resolver
src/cli.js          CLI entry point
scripts/            data fetch + Claude-BugHunter pack extractor
packs/              curated pattern packs (jsonl)
```
