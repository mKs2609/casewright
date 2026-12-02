# Roadmap

**Last updated:** 2026-11-09

One feature at a time. A step is finished only when it is **built, explained, tested, and committed by Mohit**.
The code is public on GitHub; every step reaches `main` through a pull request (see [`GIT_WORKFLOW.md`](GIT_WORKFLOW.md)).
The checklist for the step currently in progress lives in [`TASKS.md`](TASKS.md).

Status: ✅ committed · 🟡 built, waiting for review/commit · ⬜ not started

| # | Step | You will learn | Done when | Status |
|---|---|---|---|---|
| 0 | **Project documents** | How a project is specified before code | PRD, architecture, design system and the other docs are committed | ✅ |
| 1 | **Gateway skeleton + health endpoint** | Spring Boot basics, controllers, tests, Maven | `GET /api/health` returns `UP`; 3 tests pass | ✅ |
| 2 | **PostgreSQL + migrations** | Connecting to a database, Flyway, a least-privilege DB user | Gateway starts against Postgres; first migration creates `app_users`; integration test passes | ✅ |
| 3 | **Signup and login** | Password hashing with Argon2, DTO validation | A user can sign up and log in; the stored password is a hash; wrong password gives a generic error | ✅ |
| 4 | **Tokens and roles** | JWT, refresh rotation, secure cookies, Spring Security filters | Protected endpoints need a valid token; `VIEWER` is refused where `ANALYST` is required; refresh rotates; logout revokes | ✅ |
| 5 | **Errors, trace IDs, security headers** | Global exception handling, request tracing, browser security headers, request size limits | Unexpected errors return a generic message and a trace ID; every response carries a trace ID and the security headers; oversized bodies are refused; tests prove each | ✅ |
| 5a | **Automated checks (CI)** | GitHub Actions, workflows, status checks, branch protection | Every push and pull request runs the full test suite on GitHub; a pull request shows a green tick or red cross; `main` cannot be merged into while tests fail | ✅ |
| 5b | **Local HTTPS** | Certificates, TLS, keystores, trusting a development certificate | The gateway serves HTTPS locally; cookies and HSTS work over it; the scripts use it | ✅ |
| 6 | **Rate limiting** | Token buckets, backoff, config-driven limits | Login is limited per IP and per account with backoff; limits come from config; tests prove it | ✅ |
| 7 | **Incident ingestion** | Polymorphic request validation, JSON columns, baselines | The three incident kinds can be submitted, listed and fetched; baselines seeded and encrypted | ✅ |
| 8 | **Agent service + secure connection** | FastAPI, service-to-service auth, streaming responses | Gateway calls the Python agent with a service token; calls without the token are refused; agent returns a stub result | ✅ |
| 9 | **Tool 1: reputation lookup + evidence chain** | Tool design, argument guardrails, evidence records | An incident produces evidence `E1`; lookups outside the incident are rejected and logged | ✅ |
| 10 | **Tools 2–4** | Baseline comparison, pattern matching, correlation | Each tool has tests; credential stuffing and impossible travel are detected | ✅ |
| 10b | **Related incidents** | Storing indicators, cross-incident correlation | Each incident's indicators are stored; the agent is told which recent incidents share them and reports `RELATED-INCIDENTS` | ✅ |
| 11 | **Risk score, verdict, rule engine** | Combining evidence, deterministic verdicts | All six scenarios reach the expected verdict with no LLM | ✅ |
| 12 | **LLM reasoning agent** | Tool calling with an LLM, prompt-injection defence, schema-validated output | The LLM drives the tools; red-team suite passes; fallback works when the LLM is off | ✅ |
| 13 | **Dual explanation** | Generating two views from one source | SOC and plain reports are produced; every finding cites existing evidence | ✅ |
| 14 | **Audit log** | Hash chains, HMAC | Every event is logged; editing a row makes verification fail | ✅ |
| 15 | **Human approval** | State machines, separation of duties | High-risk actions wait as `pending`; approve/reject is audited; expiry and self-approval rules hold | ✅ |
| 16a | **Dashboard** | React, TypeScript, safe rendering, the design system, a page security policy | Steps are clickable; both reports render; approval works from the UI; incident text can never run as code | ✅ |
| 16b | **Live stream** | Server-Sent Events, keeping an open connection authorised | The investigation appears live, step by step | ✅ |
| 17a | **Demo scenarios** | Building a reliable demo | "Attempt breach" and the other scenarios run from the UI, each reaching its tested verdict | ✅ |
| 17b | **Red-team probe** | Showing the guardrails hold | The probe shows every hijack attempt blocked | ✅ |
| 18a | **CI security gate** (adds dependency audit, static analysis and secret scanning to the CI from 5a) | GitHub Actions, dependency audit, static analysis, supply-chain checks | Every push runs tests and scans | ✅ |
| 18b | **Evaluation** | Measuring accuracy, held-out sets, overfitting | Evaluation numbers are in the README; `SECURITY.md` ticked except the items that wait for a deployment | ✅ |
| 19a | **Containers** | Docker, Compose, reverse proxies, least privilege in containers | The whole system starts in containers in CI and passes a visitor's journey and the isolation checks | ✅ |
| 19b | **Public demo mode** | Safe public access to a demo | Sign-up closed, a "Try the demo" button, no free-text incidents for the demo account, per-visitor limits | ✅ |
| 19c | **Containers on ARM** | CI on more than one kind of processor | The containers are built and smoke-tested on ARM, like the free server, on every pull request (ADR-56) | ✅ |
| 19d | **Try it yourself** | Dev containers, GitHub Codespaces, port forwarding | Anyone with a GitHub account opens a private, working copy from the README; a short demo video shows it (ADR-62) | ✅ (the video follows) |
| 19e | **Finishing touches** | Consistent controls, filters in the address, writing for a reader | The sidebar's foot and the login button match the rest; Refresh confirms itself; the Overview's figures and types filter the incidents; a README for recruiters and engineers; an MIT licence; then a short video | ✅ (the video follows) |
| 19f | **Going live** | A real server, DNS, Let's Encrypt | The demo is reachable at its public address over HTTPS | ⏸ when a hosting account works (Oracle Cloud's card check and Azure for Students' sign-up both refused) |
| 20a | **The new look** | Design tokens, self-hosted fonts, contrast, canvas animation | Every screen in one "signal" style (near-black on a blueprint grid, one soft indigo signal colour, editorial serif, icons with the labels); a simple centred login over a dotted globe (ADR-57) | ✅ |
| 20b | **Front page** | Scroll-driven sections, progressive enhancement | A scrolling front page before login: how it investigates, two reports, a human approves, measured accuracy, red-team results | ✅ (two sections: how it investigates; two reports and a person decides) |
| 20c | **Dashboard layout** | Navigation, information architecture, accessible tabs | A sidebar with Overview and Scenarios; each incident on its own page with Evidence / Reports / Actions tabs | ✅ |
| 20d | **Design motion** | Motion that explains change, reduced motion | Count-ups, steps arriving like a feed, skeletons while loading, a branched menu and a lattice loader (ADR-61) | ✅ |
| 21 | **Code cleanup** | Refactoring without changing behaviour | Simpler code in the dashboard, agent and gateway; every suite and the mutation checks still pass | ✅ |
| 22 | **Better detection** | Held-out discipline, independent test sets, overfitting | New detection rules from the seen sets, measured once on a set committed before them and on an independent set; the result published as it came out (ADR-63) | ✅ |
| 23 | **How evidence adds up** | Combining evidence, scoring design, measuring a change honestly | Calls (and other incidents) scored on how their findings combine, measured once on a third held-out set committed before the change | ✅ |
| 24 | **Recognising requests** | Generalising beyond keywords, matching advice to the attack | A request recognised by its shape (the caller tells you to do something with something valuable), and advice that fits the request; measured once on a fourth held-out set | ✅ |
| 25a | **Analyst feedback: gateway** | Ground truth from real decisions, upserts, aggregate queries | An analyst records whether an incident was an attack or harmless; the gateway audits it and reports agreement with the verdicts, real incidents apart from demo ones (ADR-66) | ✅ |
| 25b | **Analyst feedback: dashboard** | Small forms, showing agreement honestly | On each incident, "what was it really?" and who said what; the agreement numbers on the Overview | ✅ |
| 26 | **Real incidents** | Defining what a measurement counts | Only incidents about people outside the sample employees count as real (ADR-67) | ✅ |
| 27 | **Reviewing closed incidents** | Selection bias, random sampling | The Overview offers a few closed incidents to judge, in a shuffled order nobody can steer (ADR-68) | 🟡 |
| 28 | **Finish for showing** | Presenting a project | A demo video, a README pass, interview preparation | ⬜ |

## Suggested pace (8 weeks)

| Week | Steps |
|---|---|
| 1 | 0–2 |
| 2 | 3–6 |
| 3 | 7–9 |
| 4 | 10–11 |
| 5 | 12–13 |
| 6 | 14–16 |
| 7 | 16–17 |
| 8 | 18, polish, demo video, rehearsal |

## After the roadmap (stretch)

Uploading `.eml` files · a real threat-intel feed behind a flag · analyst feedback on verdicts · grouping related incidents into campaigns · investigation replay · anchoring the audit chain externally.

## After step 18b

Deployment is steps 19a to 19d above (decided with Mohit: a live demo on Oracle Cloud's free server, a DuckDNS name, no AI model on the server; ADR-54). After it: **design and UI/UX polish** (steps 20a to 20d, from Mohit's style references). Going live was then blocked from outside the project (Oracle Cloud's card check and Azure for Students' sign-up both refused), so step 19d became **Try it yourself**: an "Open in GitHub Codespaces" button and a demo video (ADR-62); then come finishing touches and a demo video (19e); going live is step 19f, whenever a hosting account works. The final handbook was dropped: the handbook stays Mohit's own notes.

The evaluation (ADR-53) points to the biggest gap to close later: attacks phrased as calm requests with no tell-tale words; and, with the AI model on, too many false alarms (its verdicts need calibrating). Step 22 (ADR-63) tried more keyword rules: they helped only on the sets they came from, so the next round should change how evidence adds up (phone calls start with almost none), measured on a new fresh set.
