# Usage guide

Everything codefactory can do, how to read what it tells you, and how to fit it into your workflow.

- [Installing](#installing)
- [The factory view](#the-factory-view)
- [What it flags](#what-it-flags)
- [The technical review](#the-technical-review)
- [From issues to fixes: plan and prompt](#from-issues-to-fixes-plan-and-prompt)
- [Silencing what's intended](#silencing-whats-intended)
- [Keeping new problems out: baseline and check](#keeping-new-problems-out-baseline-and-check)
- [Issues on the line: SARIF and annotations](#issues-on-the-line-sarif-and-annotations)
- [Working with Claude Code](#working-with-claude-code)
- [Asking questions: trace, path, context, SQL](#asking-questions-trace-path-context-sql)
- [Configuration: factory.toml](#configuration-factorytoml)
- [Troubleshooting](#troubleshooting)

## Installing

```bash
pip install codefactory-cli     # or, from a clone: pip install -e .
pipx install codefactory-cli    # on a Mac (brew install pipx): Homebrew's Python refuses pip installs
codefactory --version
```

- **Python 3.11+**, no Python dependencies. The PyPI package is `codefactory-cli` (`codefactory` on PyPI is an
  unrelated project); the command is `codefactory`. If you installed from GitHub before, `codefactory update`
  removes that install and installs from PyPI (the two share files, so they shouldn't both be installed).
- **TypeScript / JavaScript** also needs [Node.js](https://nodejs.org) and a TypeScript 5.x compiler you installed:
  `npm install -g typescript@5`, or the folder of one in the `CODEFACTORY_TYPESCRIPT` environment variable
  (TypeScript 7, the native rewrite, has no JavaScript API yet). It never runs the one in the analyzed repository's
  `node_modules`: that's the repository's code, and codefactory never runs the code it analyzes. Module resolution
  (tsconfig `paths`, aliases, `baseUrl`) still comes from the project's own files. A monorepo whose source is more
  than about 1/64 of Node's heap (128 MB at 8 GB) is type-checked in groups of packages, one at a time, with the same
  graph (`CODEFACTORY_TS_SPLIT_MB` and `CODEFACTORY_TS_GROUP_MB` set the threshold and group size). Without a compiler,
  TypeScript/JavaScript goes through the general analyzer (matching calls by name) if the language pack is
  installed, and is skipped with a note if it isn't.
- **Every other language** (Go, Java, Kotlin, Swift, Rust, C/C++, C#, Ruby, PHP, Scala, Dart, Lua, Elixir…) needs the
  optional language pack: `pip install "codefactory-cli[languages]"`
  (or `pip install tree-sitter tree-sitter-language-pack`). Each language's grammar downloads the first time it's
  needed and is cached, so after that it works offline. Without the pack, those files are listed in the review as
  not analyzed. Without TypeScript, the pack also analyzes TypeScript/JavaScript, matching calls by name.
- `python -m codefactory …` works the same as `codefactory …`.

**Big codebases.** Files are parsed on every core (`CODEFACTORY_JOBS=N` to limit it) and the results are cached per
file in `.codefactory/`, so later runs re-read only what changed. `--no-cache` ignores every cache. `--lang python`,
`--lang typescript` or `--lang other` limit the analysis to one analyzer.

Every command takes the repository as an optional path (default: the current folder). Commands that take a name
(`context`, `trace`, `path`, `prompt`, `query`) take the path first when you give one: `codefactory trace path/to/repo checkout`.

## The factory view

```bash
codefactory view                          # writes factory.html here and opens it
codefactory view -o ~/Desktop/map.html    # somewhere else
```

| On the floor | In the code |
|---|---|
| **Zone (hall)** | A layer: a top-level folder (`api/`, `db/`…), a layer you define in `factory.toml`, or, for a flat project, a level of import depth. A zone holding most of the code is split by its next folder level. |
| **Machine** | A file. Its size is its line count; the bars inside are its functions. |
| **Belt** | Calls (or imports) between two files. Thicker means more call sites; moving dots show the direction. |
| **Dashed orange belt** | A dependency that runs backwards, from a lower layer up into a higher one. |
| **Grey machine** | Idle: nothing calls in or out. |
| **Status light** | The machine's most severe issue: red = high, amber = warn, blue = info. |

Zones run left to right from code that uses others (screens, routes, commands) to code everything relies on (data
access, utilities).

**Zoomed out**, a large codebase shows as halls, each with a summary card (files, functions, lines, issue counts,
most-used files) and one conveyor per pair of halls, labelled with the calls it carries. Hover a hall to see only its
conveyors; click it, or scroll in, and the halls fade into their machines.

![Zoomed in: machines, the belts between them, and a selected file's functions and issues](images/floor.png)

**Zoomed in:** hover a machine to see only its belts; click it for its functions (lines, callers, callees), its issues
and its neighbours. Click a function name to **trace** it: the floor zooms to what it reaches and dims everything
else, and the panel lists each call by depth with the total lines involved.

**Controls:** drag to pan, scroll to zoom, `f` to fit, `Esc` to clear. *Calls / Imports* switches what belts show.
*Tests* shows or hides test files (hidden at first when they're a large share of the code). *Find a file* jumps to a
file. The *Issues* tab lists every finding with a filter per kind; clicking one flies to its machine, and every issue
has a **Copy fix prompt** button.

**Lenses** recolour the floor for one kind of problem:

- **Duplication:** machines tinted by how many lines sit in copied functions; dashed arcs join files that hold copies
  of each other, labelled with their similarity. Clicking a copy lights up every copy.
- **Efficiency:** machines tinted by loop problems; belts that carry a loop's calls into database or network code
  turn red; a drum marks files that do I/O. Hall cards count N+1 loops per layer.
- **Size:** machines tinted by lines of code.

## What it flags

| Issue | Severity | Meaning |
|---|---|---|
| `cycle` | high | Files that import each other in a circle, counting only imports that run when a module loads (not imports inside functions or under `TYPE_CHECKING`, which are often placed there to break a loop). |
| `layer_violation` | high | An import that `factory.toml` forbids, such as `ui -> db`. |
| `io_in_loop` | warn / info | A database, network or file call, or a call into the codebase that eventually makes one, runs once per loop iteration. Reads and network calls are warn (the N+1 pattern); writes, file operations and program runs are info. Loops over a list fixed in the code (a literal, a constant, `Object.entries(CONST)`, `range(5)`, `.slice(0, 10)`) and loops in migrations are info, because they can't grow with the data. Not reported: writes inside a transaction (a `with db.session():` / `transaction(() => …)` block, or a function every caller calls inside one), calling the transaction helper itself once per batch, and `sleep` (pacing on purpose). |
| `duplicate` | warn | Functions with the same structure and the same literal strings and numbers, even with renamed variables (at least 6 lines). |
| `similar` | warn / info | Copies that were edited afterwards: 75% or more of their structure in common; 85% or more is warn. |
| `quadratic_scan` | info | `find`, `filter`, `includes`, `indexOf`… on an array inside a loop: O(n²) as the list grows. Searches in a list written out in the code don't count; the review lists only those in functions that load data (where lists can grow). |
| `sequential_await` | info | Awaits inside a loop, each waiting for the previous one; independent ones could run together. |
| `unused` | warn / info | Functions nothing calls or references. Methods are only info, and never reported when their name is called on some object elsewhere or when a framework calls them by name (React lifecycle methods, web components, Angular, Django/DRF). Lazy `require()` / `import()` counts as a use, and so do a dispatch table (`COMMANDS[name](…)`) and `getattr(obj, "name")`. |
| `test_only` | info | Code that only tests call: dead in the product, kept alive by its tests. |
| `hub` | info | A function called from 12 or more files. |
| `large_file` / `long_function` | info | Over 400 / 60 lines. |
| saved queries | your choice | Any SQL check you add in `factory.toml` (see [SQL](#asking-questions-trace-path-context-sql)). |

```bash
codefactory flags                          # everything, file:line
codefactory flags --min warn               # leave out the info-level notes
codefactory flags --kind similar --kind duplicate
codefactory flags --json                   # for scripts and agents
codefactory flags --silenced               # what's been silenced, and why
```

## The technical review

```bash
codefactory review                  # saved as codefactory-review-2026-11-26-0915.md
codefactory review --for-ai         # the same, with an evidence pack for an AI to finish the review
codefactory review -o -             # print it instead (what a pipe or Claude Code gets anyway)
```

The report has the structure of a principal engineer's review:

1. **Executive summary:** what the system is (framework, size, layers, data stores, external services, test reach,
   CI), overall health as *Strong*, *Adequate*, *Fragile* or *At risk* with what drives the grade, and the top five
   actions with effort.
2. **Project profile:** what kind of project it is, where it runs, who uses it and what sensitive data it holds,
   each with evidence, and which findings were ranked differently for it, and why.
3. **System map:** layers and how much they call each other, trust boundaries, most-depended-on code.
4. **Where change happens:** hotspots from git history, files that change together without importing each other,
   busy code only one person changes.
5. **Findings** by severity (Critical, High, Medium, Low), each with `file:line` evidence, impact, a fix and an
   effort; a finding in a hotspot says so and comes first in its severity.
6. **What is working.**
7. **Testing and release gaps.**
8. **Open questions** for the team, shaped by the profile.
9. **Review limits:** what was and wasn't analyzed.

Besides everything in [What it flags](#what-it-flags), the review checks:

| Area | Checks |
|---|---|
| Security | credentials in source, committed `.env` files, SQL built from strings (naming what's interpolated), `eval` / `exec` / `pickle` / unsafe YAML, shell commands built at runtime, TLS verification turned off, raw HTML injection, plain-HTTP URLs |
| Reliability | swallowed errors, a React UI without an error boundary, network calls without a timeout, module-level mutable state |
| Testing | no tests at all; which important code (code doing I/O, or called from many files) no test reaches, from the call graph |
| Delivery | CI present, what it runs, whether it runs on pushes; lockfile; dependencies on `*` / `latest` / git; unpinned Python requirements; runtime version pinned; README with run instructions |

**Hints.** Some checks can only guess at something the code doesn't show: whether a loop's list grows (queries,
writes, file operations and array searches inside loops), whether a test reaches code through a framework, whether a
docker-compose file deploys or just starts a developer's database, whether anyone requests a plain-HTTP URL. A check
right less than 60% of the time on held-out public repositories, labeled blind ([docs/ACCURACY.md](ACCURACY.md)), is
listed under **Hints** at the end of the findings and in the export's `hints`: not counted as findings, not in the
grade, worth a glance. It's counted again once it's measured at 60% or better. Security hints don't lower the grade either, but
the summary says how many there are and which kinds, beside the grade: one that's right can matter more than any
finding.

**`--for-ai`** appends an evidence pack: instructions for an AI reviewer, and the code of the riskiest functions
(those that delete databases or files, swallow errors, branch a lot, do I/O, and that no test reaches). An AI confirms
or rejects each finding from its cited lines and judges the risky code, reading a few thousand tokens instead of the
whole repository.

The review can't judge intent, product context, or runtime and concurrency behaviour that no rule describes. The
evidence pack exists to point an AI or a person at exactly that code.

## An audit to hand over: export

```bash
codefactory export                 # codefactory-audit-2026-11-26-0915.md
codefactory export --json          # codefactory-audit-2026-11-26-0915.json
codefactory export -o - | pbcopy   # print it (here: to the clipboard on a Mac)
```

Every finding of the review in one file, made to be given to Claude (or another AI, or a person) with: *"analyze
every finding in this audit and triage them into individual fixes sorted by severity, then complexity"*. It opens
with those instructions, so pasting the file alone works too. Each finding has:

- a **stable id** (`CF-SECU-98ec`: the area and the finding, not its count, so it keeps its id from run to run),
- **severity** (ranked for the project, with the reason when a rule changed it), **complexity** (S under an hour in
  one place, M a few hours, L a day or more) and **confidence**: *exact* (a fact read from the files: a key, a
  missing CI file), *likely* (a call chain was followed, not the conditions on it) or *lead* (rests on what static
  reading can't see: callers by name, tests through HTTP, auth done elsewhere; expect false positives),
- **every location** with its line of code, marked *(script)* or *(test)* when it isn't shipped code, the impact, the
  suggested fix and **what settles it** (specific to the finding: for an endpoint without auth, whether it really
  writes on that path and whether a check sits elsewhere), and
- the **ready-made fixes** from `codefactory plan` for exactly those locations, one line each (`codefactory prompt
  <task>` has the steps and tests).

Sorted by severity, then complexity, with a summary table first and what the audit didn't check last. The factory
view has the same file behind its **Export audit** and **Copy for Claude** buttons (building it runs the review,
about 2 s on 40k lines; `view --no-audit` skips the buttons and stays instant).

## Project profile: what kind of project this is

```bash
codefactory profile          # or --json
```

Before ranking anything, codefactory works out, with evidence for each:

| | Values | From |
|---|---|---|
| Kind | mobile app, web app (UI + API, or a Streamlit, Gradio, Dash or Panel script), web service, desktop app, web front-end, static website, command-line tool, data pipeline, library (and the other roles it also plays) | manifests (package.json, pyproject, requirements, Cargo, go.mod, Maven, Gradle, gemspec, composer, csproj, pubspec), the HTTP endpoints found, SwiftUI/UIKit and Android manifests, an index.html with no server code |
| Runs | local-first (data on the device), client app (talks to a backend), local server (this machine only), LAN server (bind address set at run time), network server, deployed server (Dockerfile, Vercel, Fly, a deploy workflow…), user's machine, browser, static hosting | where the server listens, deploy files, local databases (expo-sqlite, Realm, Core Data…) |
| Users | single user, multi-user (accounts and sign-in), no sign-in | auth libraries, endpoints that check who's asking |
| Holds | health and fitness, financial, location, contact details, photos and camera, accounts and passwords | libraries (HealthKit, Stripe, expo-location…), platform APIs, and words in the code (not comments or strings), in at least two files |

The review ranks findings for it. Each change is listed with its default severity and the reason:

| For | Finding | Becomes | Why |
|---|---|---|---|
| Local-first, one user | SQL built from strings | Low | nobody else can send it input |
| Local-first | Important code no test reaches (with writes) | High | the device holds the only copy of the data |
| Mobile app | Plain-HTTP URLs | Medium | iOS and Android block them by default |
| Mobile app | No error boundary | High | an uncaught error closes the app |
| Health or financial data | Personal data in logs or plain storage | High | special category under privacy law and app-store rules |
| Health data | Personal data sent to analytics | Critical | consent, and in the US a possible reportable breach |
| Command-line tool or data pipeline | Shell commands / eval | Medium | runs with its own user's rights |
| Server on this machine only | Request data reaches dangerous calls | High | whoever can send requests can already run code |
| Deployed server | Endpoints that change data without auth | High | it runs where others can reach it |
| Local or LAN server with open writes | CORS * | High | any web page the user opens can drive it |
| Static website | No tests, no CI | Low | no code runs on a server |
| Under 2,000 lines, not deployed, no accounts, no health or financial data | No CI / no tests | Low / Medium | a script or class project, not a team's codebase |

Detection can be wrong. Correct it in factory.toml and every review and pull-request check uses it:

```toml
[profile]
kind = "web service"            # or mobile app, web app, desktop app, web front-end, static website, command-line tool, data pipeline, library
deployment = "deployed server"  # or local-first, client app, local server, LAN server, network server, user's machine, browser
users = "multi-user"            # or single user, no sign-in
sensitive = ["financial"]       # replaces what was detected; ["none"] for nothing
```

## Hotspots: where change happens

```bash
codefactory hotspots         # or --json
```

From the last 12 months of git history (at most 5,000 commits; merges and commits touching more than 50 files,
like formatting sweeps, don't count):

- **Hotspots:** source files that are both complex (decision points in their functions) and changed often, scored
  relative to the repository. A long function nobody has touched in two years is a curiosity; one changed every week
  is where bugs and slow reviews come from.
- **Change coupling:** files that changed in the same commits most of the time with no import between them: a
  change in one needs a change in the other, and nothing in the code says so. When one is front-end code and the
  other back-end, it's an API contract kept by hand.
- **Knowledge:** busy files (6+ changes) where one person made 85% or more of them, once the repository has at least
  three regular committers. Bots (Dependabot, Renovate…) don't count as people.

The review shows them in section 4, marks findings in hotspots and puts them first within their severity, orders
long and untested functions by how often their file changes, and `plan` scores tasks in frequently changed files up
to twice as high. CI checkouts are shallow by default: use `fetch-depth: 0` for the history (the review says when
it's partial).

## From issues to fixes: plan and prompt

```bash
codefactory plan                 # top 10 tasks; --top 30 for more, --json for tools
codefactory prompt 1             # task 1 as a prompt (or by its id: codefactory prompt c24b1d)
```

`plan` groups related issues into one job each:

- a group of copies becomes **one merge**: it picks which copy to keep (from the layer the others' callers can import)
  and lists every caller to repoint;
- a function's calls in loops become **one batching job**, naming the function that needs a batched version;
- dead code becomes **one cleanup**.

Each task lists its steps, the tests that exercise the code, and a command that confirms it's done. Scores favour
severity, lines saved and number of callers; tests and one-off scripts count for less.

`prompt` prints the task as a self-contained brief for Claude Code: what, where, why, the steps, constraints (keep
behaviour identical, update every caller of anything renamed) and how to know it's done. The viewer's **Copy fix
prompt** button copies the same text.

## Pull requests: diff

```bash
codefactory diff --base main                 # new and fixed findings since the branch left main (Markdown)
codefactory diff --json                      # for scripts
codefactory diff --github --fail-on high     # annotations; exit 1 on new high findings
codefactory diff --comment comment.md        # also write the pull-request comment
```

The base is the merge-base with `--base` (default: `origin/HEAD`, `main` or `master`), extracted once into
`.codefactory/diff/` and analyzed with the same caches, so a second run after a push only re-reads what changed.
Uncommitted work counts. Findings are matched by kind + file + function (graph findings) or kind + file + the line's
text (source checks), not by line number. A new finding in a file the change didn't touch (a function that became
unused because its caller was deleted) is shown with that note.

**A patch on its own.** `codefactory diff --patch pr.diff` (or `-` to read stdin) checks the lines a unified
diff adds, without the repository: a pull request downloaded with `gh pr diff 42 > pr.diff`, `git diff main`, a
mailing-list patch, or a change an AI agent proposes. Every line check runs (credentials, SQL built from strings,
shell, eval, raw HTML, weak crypto, personal data in logs, Swift, and the shell, YAML, HTML and config checks), and
each finding points at its line in the new file. Graph findings (loops, copies, unused code) need the whole
repository: use `--base` for those. `--json`, `--github` and `--fail-on` work the same.

The repository is also a GitHub Action (`uses: dominickkubica/codefactory@v0`, which follows releases; a
release tag such as `@v0.27.0` or a commit SHA pins one; inputs `base`, `fail-on`, `comment`,
`languages`). It posts one comment per pull request and updates it on every push; check out with `fetch-depth: 0`
so the base commit is there. On a pull request from a fork (whose token can't write) the result goes to the job
summary instead. It runs codefactory from its own files and installs the language pack and TypeScript at exact
versions (the language pack hash-checked), never running the pull request's own TypeScript.

## Shell, Make, YAML, HTML and configuration

Files that aren't application code but decide how it's built, shipped and served:

| Files | Checks |
|---|---|
| Any config file (YAML, TOML, INI, `.properties`, Pkl, Terraform, Makefiles, `.patch`) | credentials: the source patterns, plus unquoted `password: …` / `TOKEN = …` with a real-looking value (`${VAR}`, `$(shell …)`, `read("env:…")` and placeholders don't count). Critical |
| Shell scripts and Makefile recipes | a download piped into a shell (`curl … \| sh`, not inside an `echo '…'` hint); `rm -rf` on a shell or Make variable that may be empty (`"$DIR/"`, `$(BUILD)/`), unless `${DIR:?}` or `set -u`; `eval "$VAR"` (not `eval "$(ssh-agent -s)"`) |
| docker-compose | `privileged: true`, `network_mode: host`; databases (PostgreSQL, MySQL, Redis, MongoDB…) published on every interface (`5432:5432`, not `127.0.0.1:5432:5432`); passwords written into `environment:` (`${VAR}`, `*_FILE` and paths don't count) |
| Kubernetes | `privileged`/`allowPrivilegeEscalation: true`, `runAsUser: 0`; `hostNetwork`, `hostPID`, `hostIPC`, `hostPath`; a `Secret` committed with `data`/`stringData` |
| HTML | scripts, stylesheets, frames, images and forms over plain HTTP (localhost aside); third-party CDN scripts without an `integrity` hash |
| Pkl, TOML, INI, Terraform | plain-HTTP URLs to registries, packages, endpoints |
| Go (with the source checks) | `InsecureSkipVerify: true`; `math/rand` for tokens; `exec.Command("sh", "-c", x)` with a built command; `http.ListenAndServe` or an `http.Server` with no timeouts |

Test folders, examples, demos and end-to-end harnesses (Playwright, Cypress) are skipped except for credentials, and
`.github/workflows` has its own checks. A "missing `set -e`" check was tried and dropped: on 24 public repositories
its 15 findings were scripts that handle errors on purpose.

## Software bill of materials: sbom

```bash
codefactory sbom -o sbom.cdx.json
```

A [CycloneDX](https://cyclonedx.org) 1.5 SBOM of every pinned dependency, from the same lockfiles the vulnerability
check reads (npm, yarn, pnpm, Poetry, uv, Pipfile, pinned requirements, Cargo, Go, Bundler, Composer). Each
component has its package URL (`pkg:npm/%40babel/core@7.24.0`), the lockfile it came from, and scope `optional` when
it's development-only. Offline. The file is deterministic (sorted, a serial number derived from the content, a
timestamp only when `SOURCE_DATE_EPOCH` is set), so the same lockfiles give the same bytes: it can be diffed in
review, signed and attested (`actions/attest-sbom`).

## Teams and organisations

- **Owners:** with a CODEOWNERS file (`.github/`, the root, `docs/` or `.gitlab/`), every finding carries its owners:
  `flags --json`, SARIF (`properties.owners`), plan tasks, the PR comment, and a "By owner" table in the review.
- **Shared policy:** `extends = "../policy/codefactory.toml"` in `factory.toml` merges an organisation's file under
  the repository's: tables merge, lists (rules, silences, queries) add up.
- **Custom rules** without code:

  ```toml
  [[rule]]
  id = "no-raw-print"
  pattern = "\\bprint\\("          # a regular expression, matched per line
  files = ["src/**/*.py"]
  severity = "info"                # high | warn | info
  message = "Use the logger: print output is lost in production"
  fix = "log.info(...)"
  ```

  Each match is a `custom` finding on the function holding it: silencing, baselines, SARIF, `diff` and the review all
  apply.
- **Audit trail:** `codefactory accept` records who (git's `user.name`) and when; `flags --silenced` shows it.
- **Dashboard:** `codefactory org repo-a repo-b … -o dashboard.html` (or `--list repos.txt`, or `--json`) analyzes
  each repository and writes one page: health, findings by severity, endpoints without auth, test reach, a trend
  line, the top findings, and findings per owner across all of them. Each run appends a daily snapshot to the
  repository's `.codefactory/history.jsonl`, which is where the trend comes from.

## The attack surface

`codefactory surface` lists every HTTP endpoint it recognises, with its method and path (router prefixes included), the
auth check it found, whether it changes data, and which risky code it reaches. Frameworks: FastAPI (decorators,
`Depends`/`Security`, `Annotated` aliases, router- and app-level `dependencies`), Flask (`@login_required` and kin,
blueprint prefixes), Django and DRF, Express-style routers (auth middleware arguments, `app.use(auth)`), Next.js API
routes, Spring (`@PreAuthorize`, `@Secured`), Go (`net/http`, gin, echo, chi), Rails (`before_action`) and Sinatra.

The review uses it two ways:
- **Endpoints that change data without an auth check:** each with the function where the change happens. High when
  other endpoints do check (likely a missing check); Low when none do and the server only listens on this machine;
  Medium when it listens locally by default but can be opened to the network; High when it listens on every
  interface.
- **Risky lines ranked by reachability:** SQL built from strings, shell commands, `eval` and raw HTML go one
  severity level up when a request reaches them, with the chain as evidence (`← reached from POST /orders → create →
  save`), and one level down when the code has endpoints and none reaches them.

It's pattern-based: an auth check done elsewhere (a gateway, a proxy, a decorator with an unusual name) isn't seen,
so "none found" is a question to answer. If the check exists, `codefactory accept` it with the reason.

## Data flow (Python)

The review's strongest security finding: **request data reaches dangerous calls**, traced through the code rather
than matched by pattern. Sources are network requests only: FastAPI, Flask and Django handler parameters and
`request.args`, `.form`, `.json`, `.GET`, `.POST`, `.headers`, `.cookies`… Sinks: SQL `execute` with a built string,
shell commands (`os.system`, `subprocess` with `shell=True` or a built string), `eval`/`exec`/`pickle`/unsafe YAML,
file paths, outgoing request URLs (SSRF), redirects and template strings. Each finding shows the chain: `parameter
`name` of GET /users → users → find_user(name) → conn.execute()`.

Not flows: a value passed through `int()`, `float()`, `uuid.UUID()`, `shlex.quote`, `secure_filename`,
`html.escape` or similar; a handler parameter typed `int`, `UUID`, a date, an enum or a `Literal`; SQL with bound
parameters (its text is a constant); a `Depends()` value; anything read back from a database (stored data used
later, "second-order" injection, isn't followed). `sys.argv` and `input()` aren't sources either: whoever runs a
program already has its rights. Severity: Critical for SQL, shell and code execution, High for the rest.

## Data flow (JavaScript and TypeScript)

The same finding for JavaScript and TypeScript, with the language pack installed (it parses with tree-sitter).
Sources: `req.query`, `.params`, `.body`, `.cookies`, `.headers` (Express, Fastify, Hapi's `.payload`), Koa's
`ctx.query` and `ctx.request.body`, `await request.json()` / `formData()` / `searchParams` in a Next.js route
handler and its `params`, and Nest parameters decorated `@Body()`, `@Query()`, `@Param()` or `@Headers()`. Sinks:
`child_process.exec` (and `spawn` with `shell: true`), SQL text (`.query()`, `.raw()`, `$queryRawUnsafe`…), `eval`,
`new Function`, `vm`, `fs` paths and `res.sendFile`, `fetch`/`axios`/`got`/`http.request` URLs, redirects, and HTML
written into a response.

Not flows: tagged SQL templates (`` sql`… ${x}` ``, Prisma's `$queryRaw`), an argument list (`execFile`, `spawn`),
`parseInt`/`Number`/`encodeURIComponent`/`path.basename`, a value checked by an allow-list (`if (!allowed.includes(x))
return`), compared to a constant, or passed through a validator; a request to a fixed host (`` `https://api.x.com/${id}` ``),
a redirect to a path on the same site or with request data only in its query string; a record looked up with the value
(`findOne`, `loadShare(...)`); a Nest parameter through `ParseIntPipe`.

## Privacy

| Check | What it finds |
|---|---|
| Personal data in logs | Log and print calls whose arguments name personal data (email, phone number, names, birth dates, addresses, location coordinates, health readings, card numbers, device ids). Text in a string doesn't count, only values put into it. |
| Personal data to analytics | The same, sent to analytics or crash reporting (Firebase, Segment, Mixpanel, Amplitude, PostHog, Sentry, Crashlytics, Bugsnag, Datadog). High: a third party gets it. |
| Personal data in unencrypted storage | AsyncStorage, localStorage, UserDefaults, SharedPreferences, MMKV writes |
| iOS usage descriptions | Code that uses the camera, photos, location, microphone, contacts, health data, calendars, Bluetooth, Face ID, motion or tracking without the matching `NS…UsageDescription`, in an Info.plist, in `app.json` `ios.infoPlist`, or added by the library's Expo config plugin |
| iOS privacy manifest | Native code (Swift, Objective-C) using a required-reason API (UserDefaults, file timestamps, system boot time, disk space) without a `PrivacyInfo.xcprivacy` or `ios.privacyManifests` in `app.json`. App Store Connect rejects such uploads. |

## Apple platforms (Swift)

| Check | What it finds |
|---|---|
| Main-thread I/O | `Data(contentsOf:)`, `String(contentsOf:)`, `FileManager` file operations, `.write(to:)` or SQLite calls inside `viewDidLoad`, `viewWillAppear`, `viewDidAppear`, layout or `draw`, or a SwiftUI `body`. Medium. |
| Retain cycles | Closures self keeps (`.sink`, `.subscribe`, `addObserver(forName:)`, repeating `scheduledTimer`, `.observe`, `self.x = { … }`) that use `self` without `[weak self]`/`[unowned self]`. Medium. |
| `try!` / `as!` | Force try and force cast, which crash on failure. Low. |
| Weakened entitlements | `disable-library-validation`, `allow-unsigned-executable-memory`, `allow-dyld-environment-variables`, `disable-executable-page-protection`, `get-task-allow` set to true. Medium. |

## The rest of a security audit

Beyond the attack surface, the review checks:

| Area | Checks |
|---|---|
| Configuration | Debug mode on in code, CORS allowing any origin, session cookies without Secure/HttpOnly, signing keys (`SECRET_KEY`, JWT secrets) written in the code |
| Crypto | JWT verification turned off (signature, `none` algorithm, expiry), ECB/DES/RC4, MD5/SHA-1 for passwords or signatures, `random`/`Math.random()` for tokens, OTPs, salts and resets |
| Mobile | Tokens or passwords in AsyncStorage/localStorage, apps allowing plain HTTP (`NSAllowsArbitraryLoads`, `usesCleartextTraffic`) |
| CI | `pull_request_target` workflows that check out the PR's code (secrets exposed to forks), PR/issue text pasted into `run:` scripts, third-party actions not pinned to a commit |
| Containers | Images that run as root, unpinned base images, secrets in `ENV`/`ARG` |
| Git history | Credentials committed and later deleted: still in every clone, so still leaked (reads up to 400,000 changed lines; a shallow clone has less) |
| Dependencies | With `--online`: every pinned version in the lockfiles (npm, yarn, pnpm, poetry, uv, Pipfile, requirements and constraints files, Cargo, Go, Bundler, Composer) against OSV.dev, grouped by package with the fixed version, dev-only packages marked and ranked lower. Sends package names and versions only. |

Checks that would flood a report are narrowed to what's security-sensitive: an MD5 for a cache key or `Math.random()`
for a colour isn't reported, only next to passwords, secrets, signatures, or tokens named for what they guard.

## Measured test coverage

"No test reaches it" is estimated from the call graph: which functions tests call, directly or not. On a 500-file
React Native app the estimate matched Jest's coverage report for 97.6% of functions. When a coverage report is in the
repository, the review uses it instead and says which one: `coverage/lcov.info` (Jest, Vitest, c8, pytest-cov
`--cov-report=lcov`, Go and Rust tools), `coverage/coverage-final.json` (Istanbul) or `coverage.json`
(coverage.py). A function counts as covered when a line of its body ran. Files the report has no data for keep the
estimate. Regenerate the report when the tests change (`npx jest --coverage`, `pytest --cov --cov-report=lcov`).

## Silencing what's intended

A loop over seven tables, a deliberate copy in a build script, a method a framework calls by name: when a finding is
intended, say so in the code, next to it. A comment on the function's line, the flagged line, or the line above
either, in any comment style:

```ts
// codefactory: ignore io_in_loop — one query per table, and there are seven
// codefactory: ignore unused, test_only: called by the router by name
// codefactory: ignore — every issue on this function
// codefactory: ignore-file duplicate — generated code     (anywhere in a file: applies to the whole file)
```

or from the command line, which writes the same rule to `factory.toml` for you (handy for review findings and for
code you'd rather not touch):

```bash
codefactory accept sql_built src/db/encryptionCopy.ts --why "the key is 64 hex characters we generate"
codefactory accept 3f9a2c --why "kept for the plugin API"     # every finding behind a plan task
```

or by hand in `factory.toml`:

```toml
[[silence]]
kind = "io_in_loop"          # or "*" (the default)
where = "src/db/backup.ts"   # a file or file::function glob
reason = "bounded by the number of tables"
```

Silenced issues leave the list but not the record: `codefactory flags --silenced` shows each one with its reason, and
SARIF output includes them as suppressed.

## Keeping new problems out: baseline and check

```bash
codefactory baseline     # writes codefactory-baseline.json: commit it
codefactory check        # exit 1 if there are issues the baseline doesn't have
```

An issue is identified by its kind, file and function, not its line, so moving code around doesn't count as new.
`check` also reports what has been fixed since the baseline; run `baseline` again after a cleanup to lock the gains
in. `check --fail-on high` fails only on new high-severity issues (the default is warn). Without a baseline, `check`
fails on any high-severity issue.

**GitHub Actions:**

```yaml
# .github/workflows/codefactory.yml
on: pull_request
jobs:
  structure:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: "3.12" }
      - uses: actions/setup-node@v4          # TypeScript / JavaScript projects
        with: { node-version: 22 }
      - run: npm install -g typescript@5     # a compiler of your own (never the PR's node_modules)
      - run: pip install codefactory-cli
      - run: codefactory check --github      # annotates new issues on the pull request, and fails on them
```

**Pre-commit hook:** put `codefactory check` in `.git/hooks/pre-commit`. After the first run unchanged code comes from
the cache, so it's quick.

## Issues on the line: SARIF and annotations

```bash
codefactory sarif --min warn -o codefactory.sarif
```

SARIF 2.1.0 is the format GitHub code scanning, VS Code and most CI tools read. The output validates against the OASIS
schema and includes every issue plus the review's line-level checks, with a rule per kind (help text and a fix;
security rules carry a `security-severity`), links between related places (each copy links to the others), stable
fingerprints so an alert follows its code through edits, silenced issues as suppressed with your reason, and, when a
baseline exists, `new` or `unchanged` on every result (`--new` keeps only new ones).

- **GitHub code scanning** (free for public repositories; private ones need GitHub Advanced Security):

  ```yaml
        - run: codefactory sarif --min warn -o codefactory.sarif
        - uses: github/codeql-action/upload-sarif@v3
          with: { sarif_file: codefactory.sarif, category: codefactory }
  ```

- **Without code scanning:** `codefactory check --github` (new issues) or `codefactory flags --github --min warn` (all)
  print GitHub Actions annotations, which appear on the pull request's changed lines on any plan.
- **VS Code:** install Microsoft's *SARIF Viewer* extension and open the file.

## Working with Claude Code

```bash
codefactory skill --hook   # writes the skill and a session-start hook; commit .claude/
```

**Staying current.** Three things keep Claude working from the latest codefactory:
- The skill records the version that wrote it. Other commands print a note when it's out of date but never rewrite
  it, so a clean checkout or CI run stays clean.
- The hook (`.claude/hooks/codefactory.sh`, added to `.claude/settings.json` without touching other settings) runs at
  each session start: it installs codefactory if missing, upgrades it at most once a day (stamp in
  `~/.cache/codefactory/`), and refreshes the skill. If a checkout of codefactory sits next to the repository, it
  installs that instead. If `codefactory` is already a command (pipx, a virtualenv), it upgrades that with its own
  Python and never runs `python3`. Failures (no network, no Python) are ignored; it never blocks a session. It is a bash script,
  which Claude Code runs on Windows through Git Bash.
- `codefactory update` upgrades on demand, the way it was installed (pipx or uv for a tool install, else pip;
  `--source` installs from somewhere else, e.g. a local checkout).

The skill tells Claude Code which command answers which question and how to read each finding, including which ones
are only hints. In practice:

| You say | Claude runs |
|---|---|
| "What should I clean up first?" | `codefactory plan`, then works through `codefactory prompt 1`, `2`, … |
| "Review the codebase." | `codefactory review --for-ai`, then confirms each finding from its cited lines |
| "What breaks if I change `useCart`?" | `codefactory context useCart` (callers, impact, tests to run) |
| "How does checkout end up writing to the database?" | `codefactory path checkout save_order` |
| "Did my change add any problems?" | `codefactory check` |

Every command prints `file:line`, and `--json` is available on `flags`, `plan`, `context`, `trace`, `path` and `query`.

**Cloud sessions** (Claude Code on the web) start from a fresh machine each time. The hook installs codefactory
there from PyPI, which cloud environments reach by default. To use your own copy instead, attach the codefactory
repository to the session (the hook then installs that checkout), or add the install to the cloud environment's
setup script.

## Asking questions: trace, path, context, SQL

```bash
codefactory context useCart               # callers, calls, impact, tests that exercise it, its issues
codefactory context src/db/orders.ts      # the same for a file: its functions, importers, imports
codefactory trace checkout                # everything checkout() eventually calls, by depth
codefactory path checkout save_order      # the shortest call chain from one to the other
codefactory brief                         # a compact Markdown map of the whole repository
```

**SQL.** `codefactory query "…"` runs a query on the graph (built in memory); `codefactory sql -o graph.db` exports it.

| Table / view | Columns |
|---|---|
| `files` | id, module, loc, layer |
| `functions` | id, file, name, qualname, line, end_line, loc, kind, decorated, exported, dynamic |
| `edges` | src, dst, kind (`call`, `ref`, `import`), count |
| `flags` | kind, severity, target, message, line |
| `function_stats` (view) | id, file, qualname, loc, fan_in, fan_out, caller_files |
| `file_deps` (view) | src_file, dst_file, calls |

```sql
-- large functions many files depend on: the riskiest code to change
SELECT qualname, file, loc, caller_files FROM function_stats
WHERE loc > 40 AND caller_files >= 5 ORDER BY caller_files DESC;
```

Saved queries become checks. Each row returned is one issue: a `target` column (a file or function id), an optional
`message`, and any other columns appended to the message.

```toml
[[queries]]
name = "risky_hub"
severity = "warn"
message = "Large function called from many files"
sql = "SELECT id AS target, loc, caller_files FROM function_stats WHERE loc > 40 AND caller_files >= 5"
```

## Configuration: factory.toml

Optional, at the root of the analyzed repository.

```toml
ignore = ["migrations", "fixtures"]   # extra folder names to skip (.venv, node_modules, build… are skipped already)
ci = ["ci/pipeline.yml"]               # a CI system codefactory doesn't know (it finds GitHub Actions, GitLab, Jenkins,
                                       # Azure, Buildkite, Drone, TeamCity, Rio and ~20 more, up to the repository's top)
tests = false                          # leave test code out of findings, the plan and the map (the same as --no-tests;
                                       # still counted for coverage). Default true.

[layers]                               # first match wins; unmatched files keep their inferred layer
ui = ["app/screens/**", "app/components/**"]
logic = ["app/services/**"]
db = ["app/db/**"]

[rules]
forbid = ["ui -> db", "db -> ui"]      # imports that are layer violations

[thresholds]
large_file = 400                       # lines
long_function = 60                     # lines
duplicate_min_lines = 6
hub_callers = 12                       # files
similar = 0.75                         # near-duplicate similarity, 0–1

[[silence]]                            # see "Silencing what's intended"
kind = "unused"
where = "app/plugins/*"
reason = "loaded by the plugin system by name"

[[queries]]                            # see "SQL"
name = "my_check"
sql = "SELECT id AS target FROM functions WHERE …"
```

## Troubleshooting

| Message | What to do |
|---|---|
| `… isn't installed. Using the general analyzer for TypeScript/JavaScript instead.` | For precise TypeScript analysis, `npm install -g typescript@5` (codefactory never runs the one in the repository's node_modules). |
| `… files in go, java … aren't analyzed` | `pip install "codefactory-cli[languages]"` |
| `SKILL.md is from an older version` | `codefactory skill` (or `codefactory update`) rewrites it; commit the change. |
| `Node.js isn't installed` | Install Node.js, or analyze only Python with `--lang python`. |
| `can't save …: the folder … doesn't exist` | Pick an existing folder with `-o`. On Windows a OneDrive-synced Desktop lives under `OneDrive\Desktop`. |
| `factory.toml isn't valid TOML` | The message names the line; fix the file. |
| Results look stale | `--no-cache` forces a fresh analysis (the cache already refreshes whenever a source file changes). |
| `unexpected error` | Run the same command with `--debug` for the full traceback, and report it. |
