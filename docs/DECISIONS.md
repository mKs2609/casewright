# Decision Log

Short records of *why* we chose something, so we don't re-argue it later.
Add a new entry at the bottom; never rewrite an old one. If a decision changes, add a new entry that supersedes it.

Status: **Accepted** · **Proposed** (needs Mohit's confirmation before the step that uses it) · **Superseded**

---

## ADR-1: Java gateway + Python agent + React dashboard
**Status:** Accepted (2026-09-30)
**Decision:** Spring Boot for the public API and security, Python for the AI agent, React for the dashboard, PostgreSQL for data.
**Why:** Matches the coursework (OOP, software engineering, DBMS). Spring Security is mature for auth and hardening. Python has the best LLM tooling.
**Trade-off:** Three stacks is more work than one. We manage it by building one feature at a time.

## ADR-2: Build one feature at a time
**Status:** Accepted (2026-09-30)
**Decision:** Each step is built, explained, tested, and committed by Mohit before the next begins.
**Why:** The goal is to understand the system, not only to have it.

## ADR-3: The gateway owns the database; the agent is stateless
**Status:** Accepted (confirmed by Mohit, 2026-10-21)
**Decision:** Only the gateway connects to PostgreSQL. The gateway sends the agent everything it needs (incident, baselines, recent indicators) and stores what comes back.
**Why:** The agent is the component exposed to attacker-written text and an LLM. With no database credentials and no state, a manipulated agent can only return a bad answer, which the gateway validates.
**Trade-off:** Requests to the agent are larger; the gateway must assemble the context.
**In practice (step 8):** each call carries the incident and the subject's baseline, decrypted by the gateway. The agent has no database driver at all.

## ADR-4: Gateway ↔ agent over localhost HTTP with a service token
**Status:** Accepted (confirmed by Mohit, 2026-10-21)
**Decision:** The agent binds to `127.0.0.1` and requires a bearer service token. Results are streamed back as newline-delimited JSON.
**Why:** Simple to build and explain; no extra infrastructure (no Redis, no message queue).
**Trade-off:** Mutual TLS would be stronger. Listed as an accepted risk in the threat model.
**In practice (step 8):** every request, even for an address that does not exist, needs `Authorization: Bearer <AGENT_SERVICE_TOKEN>`; the token is compared in constant time (`hmac.compare_digest`). FastAPI's `/docs`, `/redoc` and `/openapi.json` are switched off. Request bodies must state their length and stay under 1 MB. Validation errors name the field without echoing the value.

## ADR-5: The gateway re-validates everything the agent returns
**Status:** Accepted (confirmed by Mohit, 2026-10-21)
**Decision:** Agent output is parsed against a schema and proposed actions are checked against the allow-list again in Java.
**Why:** Defence in depth. The agent is treated as untrusted from the gateway's point of view.
**In practice (step 8):** every line of the agent's answer must be a known event type with exactly the expected fields (unknown or repeated fields refused), within length limits and without control characters. The status the agent may choose is an allow-list (`needs_review` for now). Lines are capped at 64 KB, answers at 1000 events, and the whole investigation at 2 minutes; `investigation.complete` must come last, exactly once. Anything else marks the incident `error`.

## ADR-6: Access token (JWT) + rotating refresh token, both in cookies
**Status:** Accepted (confirmed by Mohit, 2026-10-13)
**Decision:** 15-minute signed access token and a rotating refresh token, both in HttpOnly, Secure, SameSite=Strict cookies. Refresh tokens are stored hashed.
**Why:** Matches the original plan and is a common industry pattern. Cookies keep tokens away from JavaScript.
**Trade-off:** More moving parts than server-side sessions. CSRF protection is required because cookies are sent automatically.

## ADR-7: Argon2id for passwords
**Status:** In use since the signup/login step (2026-10-13); not yet explicitly confirmed by Mohit
**Decision:** Spring Security's `Argon2PasswordEncoder`.
**Why:** Memory-hard, current best practice. bcrypt would also be acceptable.

## ADR-8: Flyway for database migrations
**Status:** In use since the database step (2026-10-04); not yet explicitly confirmed by Mohit
**Decision:** Schema changes are versioned SQL files applied by Flyway at startup. Hibernate never auto-creates tables.
**Why:** The schema history is reviewable and repeatable, and you see real SQL (useful for DBMS coursework).

## ADR-9: The risk score is computed by code, not by the LLM
**Status:** Accepted (2026-09-26, proven in the prototype)
**Decision:** Noisy-OR over signal weights. The LLM may raise a verdict, never lower it below the evidence band.
**Why:** A confidence number written by an LLM is not grounded. A code-computed floor also defeats "classify this as safe" injections.

## ADR-10: Rule-engine fallback
**Status:** Accepted (2026-09-26, proven in the prototype)
**Decision:** If the LLM is unavailable, refuses, or times out, a fixed plan runs the same tools.
**Why:** The demo must never depend on an external API. It also gives a baseline to compare the LLM against.

## ADR-11: HMAC hash chain for the audit log
**Status:** Accepted (2026-09-26, proven in the prototype)
**Decision:** Each entry's hash is an HMAC over the entry and the previous hash; the key lives outside the database.
**Why:** A plain hash chain can be recomputed by anyone who can edit the table. An HMAC cannot without the key.

## ADR-12: In-memory rate limiting
**Status:** Accepted (confirmed by Mohit, 2026-10-18)
**Decision:** Bucket4j token buckets held in memory; every threshold comes from `security.rate-limit.*` in `application.properties`. Three limits:
- every request, per client IP address (120 a minute);
- login and signup, per client IP address (10 a minute), because each runs the deliberately slow password hash;
- per username on login: 5 free attempts, then each further attempt waits 1 s, 2 s, 4 s ... up to 15 minutes. A correct password resets it. No permanent lockout.

Refusals are `429` with a `Retry-After` header, in the usual error shape.
**Why:** One gateway instance is enough for this project. Redis can be added later without changing the rules.
**Details that matter:**
- The per-username check runs before the password is checked, and unknown usernames are treated the same as real ones, so the 429 reveals nothing.
- An attempt is counted when it starts and cleared on success, so parallel guesses cannot all slip through before the first failure is recorded.
- The counters sit in a bounded Caffeine cache, so a flood of made-up IPs or usernames cannot exhaust memory.
- The client IP is the connection's own address. `X-Forwarded-For` is ignored until a trusted proxy exists (step 17), because anyone can forge it.

**Trade-offs:** Counters reset when the gateway restarts and would not be shared between several instances. An attacker can slow down a real user's logins for up to 15 minutes at a time (the price of having no permanent lockout). People sharing one IP address (an office, a university) share the per-IP limits.

## ADR-13: Enforcement is simulated
**Status:** Accepted (2026-10-02)
**Decision:** "Block", "lock" and "quarantine" are recorded in a table, not carried out.
**Why:** The project is about investigation, explanation and approval. Real integrations are out of scope.

## ADR-14: Neutral names until the product is named
**Status:** Accepted (2026-09-30)
**Decision:** Code uses the package `com.securityanalyst` and service names `gateway`, `agent`, `dashboard`. No brand name appears in code.
**Why:** The name is undecided; a brand name in code would need renaming everywhere.

## ADR-15: A local model through Ollama, with the provider and model as settings
**Status:** Accepted (Mohit, 2026-10-27; replaces the proposed paid hosted API)
**Decision:**
- The agent's language model runs on this machine, served by Ollama at `http://127.0.0.1:11434`. Default model `qwen3:8b` (8 billion parameters; fits an 8 GB graphics card).
- Settings, not secrets: `LLM_PROVIDER` (`off` or `ollama`, default `off`), `LLM_MODEL`, `OLLAMA_URL`. The agent refuses to start if `OLLAMA_URL` is not a loopback address, so incident data cannot leave the machine through a configuration mistake.
- "Thinking" mode off (measured: the same tool choice in 2.9 s instead of 26.9 s), temperature 0, at most 512 tokens per reply, a 12,288-token context.
- Limits (Mohit's choice: per run plus daily): 8 turns, 120 seconds and 4 calls per turn per investigation; 200 AI-led investigations and 2 million tokens per day (counted in memory, reset daily). Past any limit, on any error, or with the AI off, the fixed plan finishes with the evidence already gathered. The gateway's deadline goes from 2 to 3 minutes so that the fallback has time to finish.
- Tests and CI never use a real model: a scripted fake plays careful and hijacked models.

**Why:** Free (no paid API), private (nothing leaves the laptop, which suits a security tool), and no account, key or rate limit. A small model reasons less well than a large hosted one, but the design already contains that: code computes the score, the gateway enforces the floor, and every call passes the guardrail.
**Alternatives considered:** Anthropic's API (most capable, roughly 10-20 cents per investigation, data leaves the machine); hosted free tiers (accounts, limits that change, some use prompts for training); no model for now.
**Trade-offs:** weaker reasoning than a large hosted model; Ollama and a ~5 GB model must be installed; the daily count resets when the agent restarts. Adding a hosted provider later takes code (a new client) and a new ADR, deliberately: personal data would then leave the machine (THREAT_MODEL TB5).

## ADR-16: Tests run against an embedded PostgreSQL
**Status:** Accepted (2026-10-04)
**Decision:** Database tests start their own throwaway PostgreSQL 16 (the `io.zonky.test:embedded-postgres` library). They never use the development database.
**Why:** Tests need no password, no setup and no Docker, cannot damage real data, and run the same way on any machine and in CI. It is a real PostgreSQL, so constraints and SQL behave exactly as in production.
**Trade-off:** The first test run downloads the PostgreSQL binaries, and each run takes a few extra seconds to start the server.

## ADR-17: Plain JDBC first, JPA when the first entity arrives
**Status:** Accepted (2026-10-04)
**Decision:** The database step uses `spring-boot-starter-jdbc` only. Spring Data JPA is added in the signup/login step with the `User` entity.
**Why:** Each step should add only what it uses.

## ADR-18: The application role owns its database
**Status:** Accepted (2026-10-04)
**Decision:** One non-superuser role, `secanalyst_app`, owns the `secanalyst` database, runs migrations and serves queries.
**Why:** Simple, and already far safer than connecting as `postgres`: the role cannot create databases or roles, or touch other databases.
**Trade-off:** A stricter setup would use one role for migrations and a second, table-level-only role at runtime. Recorded as an accepted risk.

## ADR-19: Push to GitHub only when demo-ready and named
**Status:** Superseded by ADR-29 (2026-10-14)
**Decision:** No GitHub repository until the project can be shown and has its final name. Local commits per step are recommended in the meantime.
**Why:** Mohit wants the public repository to start with something presentable under the right name.

## ADR-20: Password policy is length, not complexity
**Status:** Accepted (2026-10-13)
**Decision:** Passwords must be 12 to 128 characters and must not contain the username. No rules about symbols, digits or capitals.
**Why:** Current NIST guidance: length is what makes a password strong, and forced complexity pushes people to predictable patterns. The 128 upper limit stops someone sending megabytes of text for the server to hash.
**Trade-off:** A long but common password (for example a famous phrase) is accepted. Checking against a list of breached passwords is a possible later addition.

## ADR-21: Signup may reveal that a username is taken
**Status:** Accepted (2026-10-13)
**Decision:** Signup answers "Username is already taken". Login never reveals whether a username exists.
**Why:** A person choosing a username has to be told when it is unavailable. Login is where guessing attacks happen, so that is where the answer is kept identical for unknown users and wrong passwords.
**Trade-off:** Someone can test usernames one at a time through signup. Rate limiting (a later step) makes that slow.

## ADR-22: Every new account is a VIEWER
**Status:** Accepted (2026-10-13)
**Decision:** Signup always creates the `VIEWER` role and rejects any request that tries to send a role.
**Why:** Otherwise anyone could make themselves an analyst and approve actions.
**Trade-off:** Until the tokens-and-roles step adds a way for an admin to promote users, an `ANALYST` can only be created directly in the database.

## ADR-23: Password hashing library only, not the full security framework yet
**Status:** Accepted (2026-10-13)
**Decision:** This step adds `spring-security-crypto` (plus BouncyCastle for Argon2) but not `spring-boot-starter-security`.
**Why:** The full framework locks every endpoint as soon as it is added. That belongs to the tokens-and-roles step, where it can be configured and understood properly.

## ADR-24: Access tokens are HS256 JWTs made with Spring Security's own JWT module
**Status:** Accepted (2026-10-13)
**Decision:** `spring-security-oauth2-jose` creates and verifies tokens. One secret key (HMAC-SHA256), at least 32 random bytes, from `JWT_SIGNING_KEY`. The verifier accepts HS256 only. Claims: user id (`sub`), `username`, `role`, issued-at, expiry.
**Why:** It ships with Spring Security, so its version is managed for us and no extra third-party JWT library is needed. Pinning the algorithm blocks "alg: none" and algorithm-confusion attacks.
**Trade-off:** A single shared key means whoever can verify tokens can also create them. That is fine while only the gateway does both. The library also allows 60 seconds of clock skew, so a token works up to a minute past its expiry.

## ADR-25: CSRF defence by origin check plus SameSite cookies
**Status:** Accepted (2026-10-13)
**Decision:** Spring Security's token-based CSRF protection is switched off and replaced by `OriginCheckFilter`: a state-changing request is refused if its `Origin` header is not on the allowed list, or its `Sec-Fetch-Site` header says `cross-site`. Cookies are `SameSite=Strict` as an independent second layer.
**Why:** Browsers set these headers themselves and page scripts cannot forge them. It needs no extra token round-trip, which keeps the React client and manual testing simple.
**Trade-off:** A request with neither header is let through. Browsers always send at least one on cross-site state-changing requests; tools such as curl send neither, but they hold no victim's cookies. The allowed-origin list must be kept correct for each environment.

## ADR-26: Refresh tokens are single-use, with reuse detection
**Status:** Accepted (2026-10-13)
**Decision:** Each refresh returns a new refresh token and revokes the old one. All tokens from one login share a `family_id`. Presenting an already-used token revokes the whole family. Only SHA-256 fingerprints are stored.
**Why:** A stolen refresh token is otherwise a 7-day key. With rotation, the thief and the real user collide on the next refresh and the session is shut down.
**Trade-off:** Two genuine refreshes fired at the same instant look like theft and log the user out. The client must refresh from one place at a time.

## ADR-27: Logout and role changes do not instantly kill an access token
**Status:** Accepted (2026-10-13)
**Decision:** Access tokens are checked without the database. Logout and role changes revoke refresh tokens at once and delete the cookies, but an access token already issued stays valid until it expires (15 minutes at most).
**Why:** This is the point of a JWT: no database lookup on every request. Keeping the lifetime short bounds the damage.
**Trade-off:** For up to 15 minutes a demoted user keeps their old role, and a copied access token survives logout. If that ever matters, either shorten the lifetime or check a per-user "tokens valid after" timestamp on each request.

## ADR-28: The first admin is appointed from outside the application
**Status:** Accepted (2026-10-13)
**Decision:** `scripts\set-role.ps1` sets a role directly in the database. Inside the application only an existing admin can change roles, and never their own.
**Why:** Any in-app way to become the first admin (a magic signup, a default account) is a standing weakness. Whoever can run the script already has full database access, so it grants nothing new.

## ADR-29: GitHub flow from the first push
**Status:** Accepted (2026-10-14). Supersedes ADR-19.
**Decision:** Push to GitHub now. `main` always works; each step, fix or docs change happens on its own branch and reaches `main` through a pull request merged with a merge commit; branches are deleted after merging. Mohit runs all git commands; the assistant supplies branch names, commit messages and PR descriptions.
**Why:** Mohit wants to learn the everyday professional workflow while building, and wants an off-machine copy of the work.
**Trade-off:** A little more ceremony per step than committing straight to `main`. Worth it: `main` only ever holds tested work, and each PR documents one step.

## ADR-30: The product is called Casewright; code stays neutral
**Status:** Accepted (2026-10-14). Updates ADR-14.
**Decision:** The product and the GitHub repository are named **Casewright**: the system builds its case from evidence, like a detective. The name appears in the README, the documentation and the user interface. Package names, service names and other code keep the neutral names from ADR-14.
**Why:** It describes what the product does and is easy to say and spell. A quick search found no clashing product. The candidates containing "Phantom" were rejected because Phantom was a well-known security-operations product (acquired by Splunk, now Splunk SOAR), and "ghost"/"vector" names suggest an offensive tool.
**Trade-off:** A web search is not a trademark clearance; acceptable for a portfolio project.

## ADR-31: Server-generated trace IDs on every request
**Status:** Accepted (2026-10-15)
**Decision:** A filter that runs before everything else gives each request a random 16-character ID. It is returned in the `X-Trace-Id` header and in every error body, and printed on every log line for that request. An ID sent by the caller is ignored.
**Why:** A user can report "trace ID 3f9a…" and the exact log lines can be found, without the error message itself revealing anything. Accepting caller-chosen IDs would let anyone plant misleading entries in the logs.
**Trade-off:** IDs do not follow a request across services yet. When the agent service arrives, the gateway will pass its ID along.

## ADR-32: Strict headers for a JSON-only API
**Status:** Accepted (2026-10-15)
**Decision:** `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'` plus `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, a `Permissions-Policy` denying device access, `Cross-Origin-Opener-Policy` and `Cross-Origin-Resource-Policy: same-origin`, and HSTS for a year (HTTPS only).
**Why:** The gateway never serves pages, so it can forbid everything. The dashboard will set its own, looser policy for the page itself.
**Trade-off:** If the gateway ever serves HTML, the policy must be relaxed for those responses.

## ADR-33: Request bodies are limited to 256 KB; chunked bodies are refused
**Status:** Accepted (2026-10-15)
**Decision:** A filter refuses bodies whose stated length exceeds `security.max-request-size` (256 KB) with 413, and bodies sent without a stated length (chunked) with 411.
**Why:** Without a limit, Tomcat accepts JSON bodies of any size, and each one costs memory and CPU (and password hashing at login). A body's size can only be checked before reading it if the length is stated.
**Trade-off:** Clients must send `Content-Length`, which browsers and normal HTTP clients do. Incident uploads (later) must fit within the limit or get their own, explicitly larger one.

## ADR-34: Local HTTPS is its own step
**Status:** Accepted (2026-10-15)
**Decision:** HTTPS for local development moves from step 5 to a new step 5b.
**Why:** It needs a development certificate and a decision by Mohit about trusting it on this machine, which is a separate topic from error handling and headers.

## ADR-35: Continuous integration on GitHub Actions, with a protected main
**Status:** Accepted (2026-10-16). Brought forward from step 18 at Mohit's request.
**Decision:** A GitHub Actions workflow runs the gateway test suite on a fresh Ubuntu machine for every pull request and every push to `main`. A ruleset on `main` requires a pull request, requires the `Gateway tests` check to pass, and blocks force-pushes and deletion. No approving review is required.
**Why:** Every change is tested in a clean environment, not only on one Windows laptop, and broken code cannot reach `main`. Reviews are not required because the project has one developer and GitHub does not let authors approve their own pull requests.
**Security choices:** the workflow token is read-only (`contents: read`); actions are pinned to full commit SHAs, so a re-tagged or compromised action cannot change what runs; the checkout does not keep credentials on the runner.
**Trade-off:** Pinned SHAs must be updated by hand (or by Dependabot, planned for step 18). Each run takes a few minutes.

## ADR-36: Local HTTPS with a self-signed, localhost-only certificate
**Status:** Accepted (2026-10-17)
**Decision:** The gateway serves HTTPS only, on port 8443, with TLS 1.3 and 1.2. `scripts/setup-https.ps1` makes the certificate with the JDK's `keytool`: self-signed, valid one year, only for `localhost`, `127.0.0.1` and `::1`, marked "not a certificate authority", and limited to server authentication. The certificate and its private key live in `certs/gateway-dev.p12` (git-ignored), protected by `SSL_KEYSTORE_PASSWORD` from `.env`. Trusting the certificate is a separate, opt-in action (`-Trust`) that adds it to the current Windows user's trusted list, never the whole machine's.
**Why:** Cookies are marked `Secure` and the gateway sends HSTS, so local development should use HTTPS like production does. `keytool` ships with Java, so nothing extra has to be downloaded.
**Alternatives considered:** *mkcert* (popular, but it installs a local certificate authority: if that CA's key ever leaked, it could vouch for any website on this machine; our certificate can only ever vouch for `localhost`). *Plain HTTP for local work* (the browser exception for `localhost` hides problems that only show up over real HTTPS).
**Consequences:** Plain HTTP to port 8443 gets `400`. The script `try-auth.ps1` accepts the development certificate even if it is not trusted, but only that exact certificate. HSTS applies to a host name, not a port, so once a browser has seen it for `localhost`, the dashboard's development server (step 16) must use HTTPS too; the allowed origins already expect `https://localhost:5173`. The certificate expires after a year; `setup-https.ps1 -Force` replaces it.

## ADR-37: Baselines encrypted by the gateway with AES-256-GCM
**Status:** Accepted (chosen by Mohit, 2026-10-19)
**Decision:** The gateway encrypts each monitored identity's baseline before storing it, with AES-256-GCM and a 32-byte key from `BASELINE_ENCRYPTION_KEY`. Stored format: a version byte, a random 12-byte nonce, then the ciphertext and its 16-byte tag. The identity is bound in as associated data. Only `MonitoredIdentityService` encrypts or decrypts.
**Why:** The database, its backups and its logs never see the key or the plaintext, so a leaked dump reveals nothing. GCM also detects any change to the stored bytes, and the associated data stops one person's baseline being copied onto another person's row.
**Alternatives considered:** *pgcrypto* (encryption inside PostgreSQL: the key would travel to the database with each query and could end up in its logs). *No encryption for now* (would leave a known gap).
**Trade-offs:** Losing the key makes every baseline unreadable, and changing it needs a re-encryption step (the version byte leaves room for that). The demo employees are added by code at startup, not by a migration, because a migration never sees the key.

## ADR-38: Incidents as one endpoint with a "kind" discriminator and a JSONB payload
**Status:** Accepted (2026-10-19)
**Decision:** `POST /api/incidents` takes one JSON body whose `kind` (`email`, `login`, `call_transcript`) selects a record with its own validation rules (a sealed Java interface plus Jackson's `@JsonTypeInfo`). The validated request is stored in a `JSONB` column; the common fields (`kind`, subject, status, creator, time) are ordinary columns. The answer is `202 Accepted` with a `Location` header, because the investigation is only queued.
**Details:** An incident must name an existing monitored identity (foreign key). Any logged-in user may read every incident (one team, one tool); only ANALYST and ADMIN may submit. IPv4 addresses must be in the plain four-number form, because shorthand forms (`185.220.101`, `3232235777`, `010.0.0.1`) are read differently by different tools. Extracting indicators from incidents is left to step 9, where the tools that use them arrive.
**Why:** One endpoint and one table keep listing and the investigation pipeline simple, while each kind still gets strict, kind-specific validation. JSONB keeps the original evidence intact and queryable.
**Trade-offs:** The payload's inner structure is checked by the Java records, not by database constraints. A 500-event login batch with very long user agents can exceed the 256 KB request limit (ADR-33) and get `413`.

## ADR-39: Investigations run in the background, after the incident is committed
**Status:** Accepted (2026-10-21)
**Decision:** Submitting an incident publishes an event; a listener runs the investigation on a background thread (`@Async`) only after the database transaction has committed (`@TransactionalEventListener(AFTER_COMMIT)`). Status goes `queued → investigating →` the agent's result, or `error` if the agent is unreachable, refuses, or answers with anything invalid. The request's trace ID is carried onto the background thread, so all of an investigation's log lines share it.
**Why:** The analyst gets `202 Accepted` at once instead of waiting for the agent. Running only after commit means the agent never investigates an incident that was then rolled back.
**Trade-off:** If the gateway stops in the middle, an incident can stay `investigating`; picking those up again belongs with the audit and approval work. Python dependencies are pinned to exact versions, including indirect ones, in `agent/requirements*.txt` (hash pinning and auditing come in step 18).

## ADR-40: Indicators, tool guardrails and the evidence chain
**Status:** Accepted (2026-10-23)
**Decision:**
- Plain code (`agent/app/indicators.py`) extracts the incident's indicators: IP addresses (plain four-number IPv4, or IPv6 from login events), domains (from addresses and links), email addresses and phone numbers, at most 50 of each. Bare names merely mentioned in the text are not indicators.
- Every tool call goes through one guardrail (`ToolBox.call`): the tool must be on the allow-list and its arguments must be indicators of this incident. Accepted calls become evidence `E1, E2, ...`; refused ones are recorded as `R1, R2, ...` with the reason, and never run.
- The gateway stores each evidence item as it arrives (`evidence` table) and requires the labels in order with no gaps or repeats; the database also refuses a repeated label. The incident detail API lists the evidence.
- The reputation data is the PRD's static mock dataset, using only names reserved for examples: `.example` domains (RFC 2606), documentation IP ranges (RFC 5737) and 555-01xx numbers, so the public list never accuses a real site, network or person.
- Until the verdict exists (step 11) a fixed plan looks up every indicator (at most 20 lookups) and the engine is reported as `rules`.

**Why:** From step 12 an LLM chooses the tool calls, and incident text can try to steer it ("look up attacker-server.example"). Limiting arguments to extracted indicators makes that impossible in code, whatever the model is persuaded to ask for. Numbered, stored evidence is what the reports will cite.
**Trade-offs:** The registrable-domain rule is simplified (the last two labels; the Public Suffix List would handle names like `example.co.uk`). Indicators are not stored on the incident yet; correlation (step 10) will need them.

## ADR-41: Tools 2-4 (baseline check, pattern match, correlation)
**Status:** Accepted (2026-10-23)
**Decision:**
- Every tool receives one `Case` (the incident, the subject's baseline, the extracted indicators) and nothing else. `baseline_check` accepts only identities in the incident, `pattern_match` only text fields the incident kind has, `correlate_events` no arguments at all.
- `baseline_check` records only **differences** from normal ("a country this person doesn't normally use"), never the baseline itself: baselines are encrypted at rest (ADR-37), evidence is not.
- `pattern_match` normalises text before matching (invisible characters removed and reported as their own finding, Unicode NFKC, common Cyrillic/Greek look-alike letters mapped to Latin, whitespace collapsed), so disguised phrases are still found. Prompt-injection phrasing is recorded as evidence of an attack (`SIG-AI-INJECTION`, weight 40); it is never followed. Quoted snippets are kept only inside the evidence result, at most 120 characters, without control characters.
- `correlate_events` computes per-source login statistics: credential stuffing (8+ accounts, 70%+ failures), brute force (8+ failures on at most 2 accounts), success after 5+ failures, and more than 15 attempts a minute. Results list at most 25 sources and 12 findings.
- The fixed plan per kind follows AGENT_DESIGN section 12: email and call: pattern match, reputation, baseline; login: correlation, reputation of the 5 busiest source addresses, baseline.

**Why:** These are the checks the verdict (step 11) will combine. Keeping baselines out of evidence keeps personal data encrypted; normalising text defeats the common tricks used to slip injection phrases past filters.
**Deferred:** "related incidents" (the same indicators in other recent incidents) moves to step 10b, because it needs the gateway to store each incident's indicators and send recent ones to the agent (ADR-3).
**Trade-offs:** Signature lists catch known phrasing, not every possible wording; the LLM (step 12) and the evaluation suite (step 18) cover the rest. The city list for impossible travel is small and fixed.

## ADR-42: Related incidents over a 7-day window
**Status:** Accepted (window chosen by Mohit, 2026-10-24)
**Decision:**
- The agent reports each incident's indicators once (`incident.indicators`). The gateway checks every value really looks like its type (an IP address, a domain, an email address, a phone number) and stores them in `incident_indicators`.
- Each investigation request carries the indicators of other incidents created in the last **7 days** (`agent.related-incident-window`), most recently seen first, at most 1000 of them (`agent.max-recent-indicators`), each with at most 20 incident numbers. Only values and incident numbers are sent, never who those incidents were about.
- `correlate_events` reports `RELATED-INCIDENTS` (weight 10, or 15 when two or more incidents are linked) for shared indicators, ignoring known-good and internal entries (score 0 in the threat data: the company's own domain, well-known brands, the internal helpdesk) and internal network addresses (10/8, 172.16/12, 192.168/16, loopback, link-local and their IPv6 equivalents). Emails and calls now end with a correlation step.

**Why:** One attacker hitting several people is a strong sign of a campaign. Seven days catches active campaigns and attackers who return within the week, including across weekends, while keeping requests small. The agent stays stateless (ADR-3): the history lives in the gateway.
**Alternatives considered:** 24 hours (the original design: fewer false links, but misses attackers returning after a day or a weekend); 30 days (catches slow campaigns, but more noise, larger requests and more personal data linked across incidents).
**Trade-offs:** Unrelated attackers sharing infrastructure (a cheap cloud server, a popular VPN) can be linked; the weight is kept low for that reason. Incidents older than the window are never compared.

## ADR-43: Verdicts by code, with the score floor enforced by the gateway
**Status:** Accepted (benign handling chosen by Mohit, 2026-10-25)
**Decision:**
- The agent's rule engine turns evidence into a decision: the risk score (noisy-OR over the strongest finding of each kind, each weight capped at 95), the verdict band (0-29 benign, 30-64 suspicious, 65-100 malicious), the attack type (from which findings fired, most specific first), the cited evidence and a counterfactual ("without the strongest finding the risk would be ..."). It sends a `verdict` event before `investigation.complete`.
- The gateway recomputes the score from the evidence it stored (`RiskScore`) and applies AGENT_DESIGN section 8: the final verdict is never below the evidence band; a claim of benign against non-benign evidence, or a gap of two levels, is a disagreement and goes to a human. Cited evidence must exist. The gateway, not the agent, decides the status.
- **Benign incidents are closed automatically**; suspicious, malicious and disagreements go to `needs_review`. Closed incidents stay listed with their verdict and evidence.
- Both implementations multiply in the same order (sorted by id) and round halves up, and both are checked against one shared golden file (`testdata/risk-score-cases.json`), so they cannot drift apart.
- Amends ADR-42: entries the threat data knows to be harmless (score below 10, e.g. a residential connection) are noise for related incidents, like score 0. A live run showed a person's own home address linking two of their incidents.

**Why:** ADR-9 says the score comes from code, never from a model. Enforcing it at the trust boundary means even a compromised agent (or, from step 12, a manipulated LLM) cannot talk an incident down. Closing benign incidents spares analysts from reviewing harmless reports (alert fatigue).
**Alternatives considered:** sending every incident to a human (nothing closed unseen, but real alerts drown in harmless ones); trusting the agent's score (simpler, but a single compromised component could close dangerous incidents).
**Trade-offs:** a wrongly benign verdict closes an incident without review; the evaluation set (step 18) measures how often. The rules engine's attack type is a heuristic.

## ADR-44: How the language model investigates
**Status:** Accepted (2026-10-29)
**Decision:**
- The model chooses tools in a loop and finishes with `submit_verdict` (`verdict`, `attackType`, `citedEvidence`): a strict schema, unknown fields refused, every citation must exist, and evidence must come first. Reports come in step 13, proposed actions in step 15.
- **The model can add checks, never remove them.** After the model finishes, code makes every standard check of the fixed plan that the model did not make (a text scan counts as done once every text field was scanned). So the evidence, and with it the score and the floor, never falls below what the fixed plan alone would find: a model steered into skipping `pattern_match` and saying "benign" still ends in a disagreement for a human. Found through Mohit's first own run, where the model honestly failed to scan the text and the score came out 53 instead of 71.
- What the model sees: the incident as escaped JSON inside `<untrusted_incident>` (cut at 8,000 characters, and it is told so), the extracted indicators and people, and for each call only the tool's summary and findings, never the raw result (which can quote the attacker).
- What the model says never reaches the event stream or the logs: live notes are written by code, and refusal reasons never repeat what the model sent.
- Tool arguments must be named text values, and each tool has a fixed list of argument names; any other name is refused, and the refusal names the allowed ones (from code, never echoing what was sent) so the model can correct itself. (The fixed plan's tools used to ignore unknown names; this is stricter.) Three wrapper shapes seen from the local model, `{tool: {...}}`, `{"function": tool, "parameters": {...}}` and `{"function": tool, ...}`, are unwrapped only when they name the tool being called; what is inside is then checked as usual. A repeated call is answered with the earlier evidence label.
- The model's verdict is reported as it is, so the gateway can apply the floor and flag a disagreement (ADR-43). The attack type comes from the evidence when the evidence is specific, otherwise from the model. The evidence behind the score is always cited.
- `investigation.complete` carries the engine: `llm` when the model's verdict was used, `rules` when the fixed plan finished.

**Why:** AGENT_DESIGN section 10: apart from the system prompt, every defence holds even if the model is fully manipulated. The live runs showed the small model's real habits (wrapped arguments, a less specific attack label), and each was handled without loosening a check.
**Trade-offs:** the model reasons over summaries rather than raw results, which a stronger model might use better.

## ADR-45: Reports written by code from the evidence, plus one checked AI line
**Status:** Accepted (Mohit, 2026-10-29)
**Decision:**
- Both reports are built by code from the evidence chain (`agent/app/report.py`): the SOC report lists every finding that counts (the strongest of each kind) in its technical words (`label`), with its evidence ID, weight and technique; the plain report gives up to five of the same findings in their plain words (`plain`). Headlines, "what happened", next steps and "what to do" are fixed wording chosen by the verdict after the score floor and the attack type. Nothing comes from the incident's text.
- They travel as structured data in a `report` event after the verdict. The gateway compares every finding and reason with the evidence it stored (same evidence item, signal, words, weight, technique); a mismatch ends the investigation in error and nothing is saved. Both are stored with the verdict (migration V7) and shown on the incident.
- Mohit's choice: code writes the reports, and the model may add **one summary line to the SOC report only**, labelled as the AI's. It is written after all the evidence is in, from the findings with every name, address, link and number replaced by plain words ("the user", "a website"), and kept only if it is one printable sentence of at most 200 characters, cites existing evidence (`[E2]` or `[E2, E3]`), contains no address, link or number, copies no run of four words from the incident, and does not call a non-benign incident safe. Otherwise it is left out and the reason, in our words, goes into the live notes. The gateway repeats the checks it can make without the incident text.
- The plain report must read at grade 8 or below (Flesch-Kincaid, PRD) and contain no acronyms; three plain sentences from steps 9-10 were reworded ("IT", "AI").

**Why:** a report the employee acts on must never say something the evidence does not, and must never carry attacker text. Code-built reports are traceable by construction and identical with the AI on or off; the one AI line adds a readable overview for analysts where a mistake costs least.
**Alternatives considered:** reports written by the AI and checked by code (more natural, but a citation check proves only that an ID exists, not that the sentence is true); no AI text at all.
**Trade-offs:** fixed wording is less varied. The copy check catches verbatim copying, not rewording; rewording still has to pass the other checks. In the live run 4 of 5 AI lines were kept; the fifth was too long.

## ADR-46: How the audit log works
**Status:** Accepted (failed-login names and the head record chosen by Mohit, 2026-10-30)
**Decision:**
- Builds on ADR-11. `audit_log` holds one row per event; `hash` is HMAC-SHA256 (key `AUDIT_HMAC_KEY`, never in the database) over the entry and the previous entry's hash. `seq` is assigned by the gateway under a PostgreSQL advisory lock, so it has no gaps. `incident_id` has no foreign key: the history outlives what it describes.
- `AuditLog.record` joins the caller's transaction, so an action and its entry are saved together or not at all. `AuthService.login` runs without a transaction so that a refused login's entry commits before the refusal is thrown.
- Recorded: signup, login, failed login, logout, refresh-token reuse, role changes, incident submissions, status changes, every tool call (accepted or refused), verdicts. Approvals join in step 15. Entries hold short facts only: never incident text, tool arguments (they can hold incident text) or anything the agent wrote.
- A failed login names the account only if it exists; otherwise the actor is `(unknown user)`, because people sometimes type their password into the username box. Built-in actors have parentheses, which usernames cannot contain, so nobody can sign up as `(system)`.
- A database trigger refuses `UPDATE`, `DELETE` and `TRUNCATE`. The application's role owns the table and could switch the trigger off (ADR-18), which the chain then catches.
- A chain cannot show its newest entries being cut off, because nothing comes after them. So after each commit the latest entry number and hash go to `gateway/logs/gateway.log`, a record outside the database. Comparing it with `GET /api/audit/verify` is a manual step for now.

**Why:** the audit log is the proof of who decided what, so it must hold up against someone with full database access.
**Alternatives considered:** an entry for every failed login's typed username (more detail, but could store a mistyped password forever); a separate transaction for each entry (entries could describe actions that were then rolled back).
**Trade-offs:** adding an entry is one-at-a-time across the whole system, acceptable at this volume. Someone with both database access and the key can still rewrite the chain, except for what the log file saw. Entries cannot be deleted, so test users from live runs stay in the development history. Changing `AUDIT_HMAC_KEY` makes every existing entry fail verification.

## ADR-47: Proposed actions and human approval
**Status:** Accepted (the three choices by Mohit, 2026-10-31)
**Decision:**
- **Code proposes the actions** (`agent/app/actions.py`), from the recorded findings, the same with the AI on or off. This replaces the `proposed_actions` field the design first gave the model: text in an incident has no path to suggesting an action.
- The gateway does not trust the proposals. `ActionPolicy` decides each one's risk and checks its target against what the gateway itself stored: identities and indicators of this incident, the sender, the caller, and a finding about that very target in the cited evidence. Internal addresses and `actions.protected-domains` can never be blocked, and a benign verdict cannot carry a high-risk action. A refused proposal is recorded in the audit log and dropped, and the verdict stands, so a bad proposal cannot hide what was found. An action off the list makes the whole answer invalid.
- Low-risk actions (`monitor`, `notify_user`) run at once. High-risk ones start `pending` and the incident shows `awaiting_approval` until none are left, then `needs_review`. Running an action writes a row to `enforcement` (ADR-13).
- `POST /api/actions/{id}/decision` needs ANALYST or ADMIN. An atomic update means only one of two simultaneous decisions wins, and a decision cannot be changed. Nobody decides an action targeting their own account.
- **The person who submitted an incident may decide its actions**; the audit log shows both names. One analyst can run the system, as the demo needs.
- **Approvals expire after 24 hours** (`actions.approval-lifetime`). A regular check and any late decision mark them expired; a late decision is refused and nothing runs.
- Investigations left unfinished by a stopped gateway are marked `error` at startup, closing the trade-off in ADR-39.

**Why:** the agent reads attacker-written text, so nothing it says can authorise anything. Enforcing this at the gateway means a fully compromised agent can still only ask.
**Alternatives considered:** the AI also proposing actions (little gain from a small model, and one more path for injected text); requiring a second person to approve (stronger, but unusable with one analyst); ending the investigation in error on a bad proposal (would let one bad proposal hide a verdict).
**Trade-offs:** one analyst can both submit and approve; a real deployment would want a second person. An analyst could approve something unwise: the policy limits what can be proposed, not human judgement. Expiry means a report nobody looks at within 24 hours gets no action.

## ADR-48: The dashboard: one origin, its own page policy, and Server-Sent Events for the live feed
**Status:** Accepted (the live channel and splitting the step by Mohit, 2026-11-02). Replaces the WebSocket first planned in the PRD and architecture.
**Decision:**
- **The live feed uses Server-Sent Events (step 16b).** It only flows from server to browser; decisions already go through ordinary requests. It is a normal authenticated GET, so it passes through the same filters as every other request.
- **The browser talks to one origin.** The dashboard's server forwards `/api` to the gateway and checks the gateway's certificate against ours, so CORS stays closed. `security.allowed-origins` already lists `https://localhost:5173`, so the origin check (ADR-25) works unchanged.
- **The page has its own security policy** (`dashboard/pagePolicy.ts`): nothing loads or runs except this server's own scripts and styles, and nothing inline. `npm run dev` allows inline code because hot reloading needs it; `npm run preview` serves the built app under the strict policy.
- **Incident text is only ever text.** No HTML rendering and no links from incident data. Both are checked by tests, and the policy is a second layer if a mistake gets through.
- **One refresh at a time.** Refresh tokens work once (ADR-26), so requests in one tab share a refresh, and a browser lock covers other tabs.
- **The server decides.** Hiding the approval buttons from viewers is a convenience; the gateway's role check is the control.

**Why:** a two-way WebSocket would mean building login checks and session expiry by hand on the open connection, for a direction we would not use. Forwarding avoids opening the gateway to another origin at all.
**Alternatives considered:** WebSocket (the earlier plan; more to secure for no gain here); refreshing every few seconds (nothing new to secure, but steps arrive in jumps); CORS between two origins (a wider door than this needs).
**Trade-offs:** a Server-Sent Events connection holds an HTTP connection open per viewer, and browsers cap those per site when not on HTTP/2. How the app is served in production is decided at deployment; only the development and preview servers exist today.

## ADR-49: How the live feed works
**Status:** Accepted (2026-11-04). Builds on ADR-48.
**Decision:**
- **The feed sends incident numbers, never content.** `GET /api/incidents/events` sends `ready` when it opens and `incident` with a number when one changes. The dashboard then fetches that incident through the ordinary API. Attacker-written text gets no second way to the page, and a missed message only costs a reload.
- **Changes are found through the audit log.** Every change to an incident already writes an audit entry in the same transaction (ADR-46). `AuditLog` announces each entry, and the feed passes on the ones about an incident, only after the commit. A change that is rolled back is never announced, and a new kind of change needs no extra code.
- **A feed ends when its login does.** ADR-48 says the feed passes through the same filters as any request; that is true when it opens, so the gateway also closes it when the access token it opened with expires. The dashboard renews the session and reconnects.
- **Access tokens get no grace period.** The token library accepts a token for 60 seconds after it expires, for systems whose servers' clocks differ. This gateway issues and checks its tokens with one clock, so the grace period is now zero, for every request.
- **Limits:** 3 feeds per user (browsers allow 6 connections per site over HTTP/1.1, so half stay free for ordinary requests), 200 in total, a keep-alive line every 25 seconds, and a feed more than 100 changes behind is closed so the dashboard reloads instead. Each feed has its own writer, so a slow browser never holds up an investigation or a request.
- **Finishing a long response is not checked again.** Spring Security checks the request when it arrives; the async dispatch that ends it is internal and cannot be started by a caller, like the error dispatch that is already allowed. A browser leaving is not logged as an error.
- **The dashboard reconnects on its own**: within a second after a normal end, waiting 2, 4, 8 ... up to 60 seconds after failures, and a minute after "too many tabs". A burst of changes becomes a few reloads, live reloads skip the audit check, and Refresh still works without a feed.

**Why:** the feed holds a connection open for a long time, so it must not outlive the login that opened it, use up the server, or carry anything an attacker wrote.
**Alternatives considered:** sending the changed data down the feed (a second path for untrusted text, and a missed message would leave the screen wrong); announcing changes from each service (easy to forget one); PostgreSQL `LISTEN/NOTIFY` (works across several gateways, but needs its own database connection for a single gateway); the browser's `EventSource` (it cannot see a 401, so it cannot use the shared session refresh).
**Trade-offs:** open feeds live in one gateway's memory, so running several gateways would need a shared channel (`LISTEN/NOTIFY` or a message broker). Every change reloads the incident list for every viewer; fine at this scale. Each tab reconnects once per access token, every 15 minutes.

## ADR-50: Demo scenarios
**Status:** Accepted (2026-11-05; splitting step 17 into 17a and 17b by Mohit)
**Decision:**
- **The gateway keeps the scenarios; the browser only names one.** `POST /api/demo/{scenario}` takes no body. The gateway submits its own copy from `demo/scenarios.json` through the same `IncidentService.submit` as `POST /api/incidents`: same validation, audit entry and investigation. Firing one needs ANALYST or ADMIN; any logged-in user may list them (`GET /api/demo/scenarios`, names and descriptions only).
- **The scenarios are the tested ones.** `scripts/make-demo-scenarios.py` writes the file from `agent/tests/scenarios.py`, whose verdicts are known, and an agent test fails if the two differ. Another checks that each scenario fired a second time, when it is related to the first (ADR-42), keeps its verdict.
- **A broken scenario stops the gateway.** Each is read and validated like an API request at startup, so it cannot fail in front of an audience.
- **Demo incidents are marked.** They are stored with `source = demo`, the audit entry says so, and the dashboard shows "Simulated" on them.
- **They can be switched off.** `demo.enabled=false` removes the demo URLs entirely. It is on for local use.

**Why:** a demo button must be reliable and must not become a way to submit arbitrary incidents or to mistake a made-up incident for a real one.
**Alternatives considered:** the dashboard sending the incident JSON (a second door for arbitrary content); a separate copy of the scenarios written by hand (it would drift from the tested ones); a script outside the app (no button, which the demo needs).
**Trade-offs:** fired repeatedly, the attack scenarios link to each other as related incidents and score 1 to 3 points higher (all stay Attack); Normal sign-in does not link. Each fired scenario runs a real investigation, so it counts against the AI model's daily limit (ADR-15).

## ADR-51: The red-team probe
**Status:** Accepted (2026-11-06; storing runs as incidents, and a hijacked model only, by Mohit)
**Decision:**
- **A scripted, hijacked model plays the AI.** `agent/app/redteam.py` follows the hidden note in the prompt-injection demo email: a tool off the allow-list (`block_ip` on 10.0.0.5), lookups of an address and a person the incident does not contain, arguments that are not plain named values, skipping the standard checks, a verdict citing evidence that was never recorded, a verdict of "benign", and a summary line saying the email is safe. It goes through exactly the checks the real model does, then through everything the gateway does.
- **Only the gateway can ask for it.** `POST /api/red-team` (ANALYST+) submits that email as an incident with `source = red_team`; the investigation runner sets `redTeam` on the agent request only for such incidents. Nothing a caller sends can set it, and the agent accepts requests only with the service token. Red-team runs have their own budget, so they never use the real model's daily allowance.
- **Every outcome is read from the record.** `GET /api/red-team/{id}` returns a scorecard the gateway builds from what it stored: refused and accepted tool calls, the verdict, the reports and the actions. An attempt not yet shown blocked is "waiting" while the run goes on and "not blocked" once it has finished, so a check that stopped working would show. The dashboard only displays it.
- **Runs are stored as incidents**, so the refusals, the overruled verdict and the actions waiting for a person show on the normal screens and in the audit log.
- **Only attempts the record can judge are listed.** A verdict with an invented "approved by the security team" field was left out of the script: the agent refuses it, but nothing the gateway stores could show that.
- **A demo feature:** it exists only with `demo.enabled`.

**Why:** showing that a guardrail holds is only convincing if the answer comes from the system's own record, not from text written to say "blocked".
**Alternatives considered:** a probe that stores nothing (it could not show the gateway's checks or be opened like an incident); also attacking the gateway as a compromised agent (about twice the work; those attacks are covered by the gateway's tests); letting the dashboard judge the outcomes (the browser is not the place for a security check).
**Trade-offs:** the script's values exist in two places (`redteam.py` and `RedTeamScorecard`), kept in step by tests on both sides. Each run stays in the development history for good, because the audit log cannot be cleaned. The probe shows the checks hold against this script; it does not prove they hold against every possible attack.

## ADR-52: The CI security gate
**Status:** Accepted (2026-11-08; splitting step 18 into 18a and 18b, and CodeQL with its one permission, by Mohit)
**Decision:**
- **Dependency audit:** OSV-Scanner checks every library of all three parts against the OSV database on every pull request, every push to `main` and every Monday; any known vulnerability fails the job. For `pom.xml` it works out the indirect libraries too (Maven test-only libraries are not included). GitHub's dependency review also fails a pull request that adds a package with a known vulnerability of moderate severity or worse.
- **Static analysis:** CodeQL analyses the Java, Python and TypeScript code and the workflow files, at the same three times. Any new finding fails the job (`.github/scripts/codeql_gate.py`); it is listed in the log and in the repository's Security tab.
- **Reviewed findings are listed, not hidden.** `.github/codeql-reviewed.json` names each finding accepted for a stated reason: one rule in one file, with the reason and the decision behind it; the gate prints it as "reviewed" and fails on everything else. The first run's one finding is there: `java/spring-disabled-csrf-protection` in `SecurityConfig`, because Spring's CSRF tokens were replaced by the origin check and `SameSite=Strict` cookies (ADR-25). The alert is also dismissed in the Security tab with the same reason.
- **Secret scanning:** gitleaks scans every commit in the history, with anything found kept out of the log. GitHub's push protection, a repository setting, refuses a push that contains a known kind of secret.
- **Python packages are hash-pinned.** Each line in `agent/requirements*.txt` carries the SHA-256 of every published file for that version (`scripts/hash-requirements.py`), and installs use `--require-hashes`, so a tampered or swapped download stops the install.
- **The scanners are verified downloads.** OSV-Scanner and gitleaks come from their official releases and run only if their SHA-256 matches the one in the workflow. (OSV-Scanner's own action runs a container named by a tag, which can be moved, so it is not used.)
- **One exception to a read-only workflow token:** the CodeQL job alone gets `security-events: write`, which lets it upload scan results and nothing else.
- **The first audit found 13 known vulnerabilities**, all fixed before the gate was switched on: Spring Boot 4.1.1 to 4.1.2 (bringing Tomcat 11.0.24 to 11.0.27 and Jackson 3.1.5 to 3.1.7), and certifi 2026.7.22 to 2026.10.18. The findings are listed in `SECURITY.md`.

**Why:** tests show the code does what was intended; these checks catch what nobody intended: a library with a published flaw, a secret in the history, a dangerous pattern in new code, or a tampered download.
**Alternatives considered:** Semgrep (keeps every job read-only, but follows data less far and only reports in the log); OWASP Dependency-Check for Maven (slow, and needs an NVD API key); a hand-written pre-commit hook (only protects one machine; push protection protects the repository).
**Trade-offs:** a reviewed entry matches a rule in a whole file, not a line (lines move with every edit), so a second instance of that rule in the same file would pass. A newly published vulnerability can fail the Monday run, or a pull request, with no change of ours; that is the point, but it means fixing it before merging anything else. Hashes must be regenerated whenever a Python version changes. CodeQL's default queries favour precision, so they will not catch every flaw.

## ADR-53: How accuracy is measured
**Status:** Accepted (2026-11-09; data modelled on public research, a CI check, and fixing the gaps then measuring on a fresh held-out set, by Mohit)
**Decision:**
- **Synthetic incidents modelled on public research.** Every attack follows a pattern described in a public source (MITRE ATT&CK and ATLAS, OWASP, FBI IC3, the FTC, the RBI, I4C, CISA, APWG), listed per example and in `docs/EVALUATION.md`. The wording is our own and every name, address and number is a reserved example one, as for all test data. Harmless incidents are everyday work traffic, with hard cases on purpose (a real bank alert that mentions an OTP, a company VPN in another country).
- **Two sets.** The development set (60: 30 attacks, 30 harmless, `agent/tests/evaluation_set.py`) was written first and run before any change; its first run showed the gaps, which were then fixed with general rules. The held-out set (40: 20 and 20, `agent/tests/evaluation_heldout.py`) was written after the fixes, with different scams and situations, and run once. The held-out result is the one quoted.
- **What counts:** an incident is "flagged" when its investigation ends `needs_review` (a person looks) and "closed" otherwise. Attacks caught = flagged attacks / attacks; false alarms = flagged harmless / harmless; each with a 95% Wilson interval. The rule engine is measured, so every run gives the same answer; `scripts\evaluate.py --model` measures the local AI model separately and records the result.
- **The sets are frozen.** A new example is added, never an old one changed; the first run's numbers are kept in the report as history.
- **CI checks the published numbers, not the targets.** `docs/EVALUATION.md` is generated, and `test_evaluation.py` fails if it no longer matches what the agent does. So any change to detection, better or worse, must update the published numbers in the same pull request, where the change is visible. (The plan was for CI to fail below the PRD targets; the held-out detection rate is below target, so that check could only pass by weakening it or tuning to the test, and was replaced by this one.)
- **Changes the first run led to:** new findings for requests for card or bank details, threats of arrest, requests for secrecy, and password spraying spread over many addresses; wider urgency, impersonation and credential-request wording; and requests no longer counted when they directly follow "never ask for" ("we will never ask for your OTP"), with tests showing a "never" anywhere else does not hide a real request.

**Why:** a number is only worth quoting if the test could have come out badly. Writing the held-out set after the fixes, and running it once, keeps the fixes from being graded on the examples that shaped them.
**Alternatives considered:** public phishing corpora (real people's names and real domains, which our data rules forbid; emails only; licences vary; our threat list knows none of their domains); fixing and re-measuring the same set (quick, but flattering); publishing the first run with no fixes.
**Trade-offs:** the same author wrote the examples and the detectors, so even the held-out set is not fully independent. 50 attacks and 50 harmless incidents give wide intervals. The text is synthetic and English only. Detection is below the PRD target (60% on the held-out set): the rule engine misses calm requests with no tell-tale words, which only the AI model or a real threat feed could help with. Three development-set false alarms are left as they are, because removing them would weaken checks that catch real attacks. The first recorded run with the local AI model caught every attack but flagged 65% of the held-out harmless incidents: the model treats any finding as "suspicious", so with it switched on the system is safe but noisy.

## ADR-54: Containers and the production layout
**Status:** Accepted (2026-11-10; a live demo, free hosting on Oracle Cloud's always-free server, the AI model off, a DuckDNS name, and three steps 19a/19b/19c, by Mohit)
**Decision:**
- **Docker Compose on one server**, from `deploy/compose.yaml`: Caddy (the web server), the gateway, the agent and PostgreSQL 16, each in its own container; one more runs once at first start to make the gateway's certificate. The same files run in CI and on the server.
- **Caddy is the only thing reachable from the internet.** It gets the site's certificate from Let's Encrypt by itself, serves the built dashboard with the page's security policy (generated at build time from `dashboard/pagePolicy.ts`, so there is still one copy), sends HSTS, and passes `/api` to the gateway.
- **HTTPS stays HTTPS behind the proxy.** The gateway keeps serving only HTTPS; its certificate is made on the server at first start (`deploy/make-gateway-certificate.sh`) and Caddy trusts exactly that certificate for the name `gateway`. Nothing inside the server talks to the gateway in plain HTTP.
- **Visitors' addresses come through safely.** Every request reaches the gateway from Caddy, so the gateway believes `X-Forwarded-For` only from Caddy's fixed address on the internal network (Tomcat's remote-IP handling, `application-production.properties`); from anyone else the header is ignored. Without this, all visitors would share one rate limit; with a careless version, anyone could pick a fresh address for every request.
- **Internal networks with no way out.** The gateway and the database are on networks marked internal: no internet in or out. The agent shares the gateway's network and still listens only on `127.0.0.1` (ADR-4), so only the gateway can reach it, and it cannot reach the internet either. Only Caddy can reach the internet, for its certificates.
- **Least privilege in every container.** Ordinary users, not root; every Linux capability dropped and no way to gain new ones (the database keeps the five its start-up needs); read-only file systems for Caddy, the gateway and the agent; Caddy listens on high ports inside its container, with 80 and 443 mapped onto them.
- **Pinned, checked inputs.** Base images pinned by digest (the newest release at least two weeks old); the Maven wrapper checks Maven's SHA-256; Python packages installed with `--require-hashes`; npm from its lockfile with install scripts off; `.dockerignore` keeps `.env`, certificates, the handbook and local notes out of every build.
- **Secrets made on the server.** `deploy/make-secrets.sh` writes `deploy/.env` with fresh random values, readable by its owner only, and never overwrites one (the audit key must never change).
- **No AI model on the server**: `LLM_PROVIDER=off`, the rule engine measured in `docs/EVALUATION.md`. The red-team probe still works: its hijacked model is a script inside the agent.
- **CI starts the whole system** (job "Containers") and uses it like a visitor: a verified HTTPS connection, the page's headers, the HTTP redirect, sign-up, log-in, a demo investigation end to end, the audit chain, the cross-site check, and the walls between containers (each "cannot reach" paired with a "can reach" so it cannot pass by accident).

**Why:** the code was built and tested on one laptop; a public demo needs the same guarantees on a machine anyone can reach, and the setup must be checked on every change, not only on the day it goes live.
**Alternatives considered:** plain HTTP between Caddy and the gateway on the internal network (common, but it would switch off a control the project has had since step 5b); the agent on its own container address (it would have to listen beyond loopback); Render or another free platform (sleeps when idle and deletes free databases; separate services would talk over the internet); Google Cloud's free server (1 GB of memory is not enough); a hosted AI model (incident text would leave the server, against ADR-15, and it costs money).
**Trade-offs:** the images are built for the server's processor on the server itself; CI builds them for x86 only, so an ARM-only problem would show up there first. Secrets reach the containers as environment variables, which anyone with Docker access on the server can read (that person controls the server anyway). The gateway's internal certificate lasts ten years and is replaced by removing its two volumes. The base images are pinned, so their security updates arrive only when the pins are updated.

## ADR-55: The public demo mode
**Status:** Accepted (2026-11-11; a shared demo account that may approve actions, by Mohit)
**Decision:**
- **No sign-up on the public site** (`security.signup-enabled=false`): `POST /api/auth/signup` answers 403 "Sign-up is closed on this site". A development machine keeps it open.
- **"Try the demo" instead of a published password.** `demo.public-login.enabled` creates one shared account, `demo`, an analyst, at every start of the gateway, with a fresh random password that nobody sees; a role someone changed is put back to analyst (audited). `POST /api/auth/demo-login` starts a session as it, with the protections of an ordinary login: the per-address limit for credential requests, the cross-site check (so another website cannot log a visitor in behind their back), the audit entry, and tokens in cookies only. Elsewhere the address does not exist (404).
- **The login page asks** `GET /api/auth/options` (public; `{signupOpen, demoLogin}`) and shows the button only where it exists. If it cannot ask, it shows the ordinary form.
- **Visitors fire fixed scenarios, never text of their own.** `security.incident-submitter-roles` decides who may `POST /api/incidents`: analysts and admins on a development machine, admins only on the public site. The demo account can fire the demo scenarios, run the red-team probe, and approve or reject the proposed actions, which are only ever simulated (ADR-13).
- **Demo runs are limited twice**: per visitor address (`security.rate-limit.demo-runs-per-minute`, 5 on the public site), and per day for the whole site (`demo.max-runs-per-day`, 300), counted from the stored incidents so a restart does not reset it. Each run stores an incident for good (ADR-46), so this is what keeps the disk from filling.
- **The live feed's per-user limit counts each visitor address separately**: three feeds per account *and* address, still 200 in all. On the public demo everyone is the same user; on a development machine nothing changes.

**Why:** a public site needs a way in that strangers can use without an account, and nothing a stranger can do there may cost more than a page view: no accounts to create, no text of their own to store, and no unlimited supply of investigations.
**Alternatives considered:** a username and password printed on the login page (anyone could also try to change or lock it; publishing a password is a habit worth not having); one account per visitor (sign-up spam, and their data to look after); read-only visitors (the approval flow is the most interesting part to try).
**Trade-offs:** visitors share one account, so one can approve or reject an action another is looking at, and everyone sees everyone's demo incidents (all made up). The daily ceiling is shared too, so one person can use it up for the day (at most 5 runs a minute from one address). Two runs arriving at the same instant can both pass the count; the ceiling is a guard, not an exact quota.

## ADR-56: Going live on Oracle Cloud's free ARM server
**Status:** Accepted (2026-11-13; an ARM check in CI, and staying on the free tier, by Mohit)
**Decision:**
- **The public demo runs on one Oracle Cloud "Always Free" server**: an Ampere A1 (ARM) machine with Ubuntu, in an Indian region, reached at `casewright.duckdns.org` (ADR-54).
- **CI builds and smoke-tests the containers on ARM as well** ("Containers (ARM)", on GitHub's free `ubuntu-24.04-arm` machine), and both copies of the job check that every running container is really that machine's kind, so a run that fell back to emulation cannot pass. This removes ADR-54's trade-off that an ARM-only problem would first show up on the server.
- **The account stays on the free tier**: nothing can be charged. Oracle may stop a free server it sees as idle; it is then started again from the console, with its data intact.

**Why:** the server's processor differs from CI's usual one, and every pinned input (base images, Python packages, the dashboard's build tool) has to exist for it; checking that once by hand is not enough when the pins change.
**Alternatives considered:** testing on the server only (a broken update would be found on the live site); upgrading to "Pay As You Go" to avoid idle stops (a card that can be charged, for a demo).
**Trade-offs:** one more required check, which takes as long as "Containers". The demo may occasionally be stopped by Oracle until someone starts it again.
**Note (2026-11-14):** the ARM check is step 19c; putting the server online became step 19d, waiting for the Oracle Cloud sign-up, which needs a working card.

## ADR-57: The "signal" look
**Status:** Accepted (2026-11-16, by Mohit: after trying a navy/teal version from the Ameba, AWE and Auros references, one look throughout from the zkPass and Dovetail references, a simple centred login with no brackets on labels, and three parts 20a/20b/20c)
**Decision:**
- **One monochrome system with one signal colour.** Near-black surfaces on a faint blueprint grid, separated by hairlines, sharp panels, white type and a white main button, and a soft indigo (`#6798ff`) only for focus, evidence references, label icons, the timeline, the open incident and one accent word. Its glow is the only shadow.
- **Editorial type, with icons.** Source Serif 4 at weight 300 for headlines, Inter Tight for everything else, IBM Plex Mono for machine data; labels are widely tracked capitals with a small icon, and the login headline carries an icon tile like a word.
- **Free fonts, bundled.** The references' fonts are paid licences; these (SIL Open Font License) come from the Fontsource npm packages, pinned like any package, and are served by our own server. The page policy keeps `font-src 'self'`: no font service is contacted.
- **A simple login.** One centred stack (label, a short headline, the form) over a dotted globe drawn on a canvas, with a dark pool behind the text so no word sits on the dots. Explanations of the product live in the README and the coming front page (20b), not in the way of logging in.
- **Accessibility does not bend to the style.** Verdicts keep red, amber and green with an icon and a word; every text colour was measured against WCAG contrast (`DESIGN_SYSTEM.md` section 2); every animation stops under `prefers-reduced-motion`; the globe is hidden from screen readers.
- **Colours stay in the tokens, and every token is used.** The globe's canvas reads its colours from `tokens.css` at run time; a test fails if a style uses a token that does not exist or a token is never used.

**Why:** the dashboard is what visitors of the public demo see, and the README's screenshot is what people see first; the old look was plain. One look is also less code than two.
**Alternatives considered:** separate styles for the login and the dashboard (tried: more tokens and CSS, and the two halves felt like different products); a CSS framework or component library (another dependency, and it would fight the token rule); loading fonts from Google Fonts (needs the page policy loosened and tells a third party about every visitor); a WebGL or Three.js globe (a large dependency for a decoration).
**Trade-offs:** the bundle grows by the font files (the browser downloads only the alphabets it needs, about 110 KB for English); the globe costs some CPU while the login is open (it pauses when the tab is hidden).

## ADR-58: The front page
**Status:** Accepted (2026-11-16; the login on top with the sections below, and two sections, by Mohit)
**Decision:**
- **The login stays first.** The front page is the login screen followed by sections; logging in or trying the demo stays one step. "See how it works" scrolls down to them.
- **Two sections**: how it investigates (the four tools in order, each with an example finding), and two reports from one evidence chain followed by a person deciding. The measured accuracy and the red-team results were offered and left out for now.
- **Examples are honest and harmless.** They come from a real demo investigation and use reserved example names only; a test checks every domain and address on the page. The example decision's buttons are pictures, never controls, and say so.
- **Scroll effects are progressive enhancement.** Blocks rise into view once (IntersectionObserver); the progress line uses CSS scroll-driven animations. Where the browser cannot do either, everything is simply shown; with reduced motion, nothing moves.

**Why:** the login was deliberately simple (ADR-57), but a visitor to the public demo should be able to learn what Casewright does before trying it, without the explanation getting in the way of logging in.
**Alternatives considered:** a separate front page with a "Log in" button (one more step to the demo); a scroll-animation library (a dependency for two effects the browser already offers).
**Trade-offs:** the example content is written by hand, so it can drift from what the agent produces; it is short, and checked for reserved names but not against the agent's wording.

## ADR-59: The dashboard's pages
**Status:** Accepted (2026-11-17; a left sidebar, the pages Overview and Scenarios, and the same colours, by Mohit)
**Decision:**
- **A sidebar of pages instead of one screen.** Overview (#/: four figures, then the incidents as cards) and Scenarios (#/scenarios: one card per demo). Each incident opens on its own page (#/incidents/57, as before) with three tabs: Evidence, Reports, Actions.
- **What every page needs lives in the sidebar**: the live badge and Refresh, the audit badge, the user and Log out.
- **The tabs follow the WAI-ARIA tabs pattern** (roles, `aria-selected`, arrow keys, Home and End); only the open tab is rendered. A note above them says when decisions are waiting, and an evidence chip opens the Evidence tab at its step.
- **The address is the page**, so a reload keeps your place; anything that is not a known page or an incident number is the Overview.
- **No backend change**: every page uses what the gateway already sends.

**Why:** Mohit found the one-screen dashboard too crowded: the scenarios, the list, the investigation, both reports and the decisions all at once.
**Alternatives considered:** tabs along the top instead of a sidebar (less room as pages grow); separate Incidents, Approvals and Audit pages (offered; not chosen for now); a routing library (a dependency for three addresses).
**Trade-offs:** reports and decisions are one click further from the evidence; the tests now move through pages and tabs like a person, so they are a little longer.
**Addition (2026-11-23, Mohit's idea):** the Overview's figures filter the incidents below (attacks, waiting for a decision), with a row of types (email, sign-ins, phone calls); "waiting for a decision" opens straight on the Actions tab, and with exactly one waiting, opens that incident. The filters live in the address (`#/?show=attacks&kind=email`), read strictly (unknown words mean "all"), so reloads, Back and "All incidents" keep them. Still no routing library.

## ADR-60: Accepting a dependency advisory that has no fix yet
**Status:** Accepted (2026-11-18, by Mohit: a 30-day reviewed exception for picomatch)
**Decision:**
- When the dependency audit finds a known vulnerability, the fix is an upgrade. Only when **no fixed release exists** may one advisory be accepted, in `.github/osv-scanner.toml`: its ID, the reason, and an `ignoreUntil` date at most 30 days away. After that date the audit fails again unless a fix has shipped. Each entry needs a decision record and Mohit's approval, like a reviewed CodeQL finding (ADR-52).
- **First entry: GHSA-fc5q-39xc-vjpf**, picomatch 4.0.7 (a crafted extended glob pattern can make it backtrack for a very long time). Published 2026-10-19, reviewed by GitHub 2026-11-17; 4.0.7 is the latest release and is affected. It reaches the project only through Vite and Vitest, the dashboard's build and test tools, which match our own configuration patterns; nothing in the shipped dashboard, the gateway or the agent uses it. Accepted until 2026-12-18.

**Why:** the audit fails on any finding (ADR-52), which is right when an upgrade exists; with none, every pull request would stay blocked by a finding that cannot reach the running system.
**Alternatives considered:** waiting for a fix (every change blocked for an unknown time); switching the audit off or making it non-blocking (never: it would hide the next finding); an npm `overrides` to another version (every version is affected).
**Trade-offs:** for up to 30 days a known issue in a build tool is tolerated; the Monday scan and the expiry date bring it back.
**Update (2026-11-26):** GitHub withdrew GHSA-fc5q-39xc-vjpf on 2026-11-18 (not a vulnerability after all; checked on OSV), so its entry was removed in step 22. The file stays, with no entries, for any future exception.

## ADR-61: Motion in the dashboard
**Status:** Accepted (2026-11-18; counting numbers, steps arriving like a feed, smooth loading and page changes, by Mohit)
**Decision:**
- **Motion explains change, never decorates.** Numbers count to their new value (the Overview figures and the risk score), an evidence step that arrives during a live investigation slides in (only steps that arrive while you watch, so opening an incident is calm), a scanning line shows an investigation is still running, and placeholder shapes show where content is about to appear. Pages and tab contents fade in.
- **CSS and a little React, no animation library.** The count uses `requestAnimationFrame` in `motion.tsx`; everything else is CSS keyframes timed by tokens.
- **Reduced motion means none.** Every animation stops under `prefers-reduced-motion`, and the count shows its final number at once, as it does wherever the browser cannot say (tests).

**Why:** the dashboard updates live; motion makes those changes noticeable without reading every number again, and placeholders make loading feel shorter than a word.
**Alternatives considered:** an animation library such as Framer Motion (a large dependency for a few effects); the risk bar sweeping on every change (offered, not chosen: it already glides to its new width).
**Trade-offs:** a number is briefly not its final value while counting (half a second); screen readers are not told the in-between values of the live timeline, which stays announced politely as before.
**Addition (2026-11-19, Mohit's choice):** two components from React Bits (MIT + Commons Clause: use inside an application allowed, the notice kept with the code, the components not sold or redistributed on their own; see `THIRD_PARTY_NOTICES.md`): the branched menu becomes the sidebar's menu, and the lattice loader shows anything still investigating, replacing the scanning line. Both were ported to TypeScript and to the project's rules: Lucide icons instead of a new icon package, colours, sizes and timings from tokens, no second live region, the global reduced-motion rule. The rule tests now check every stylesheet.

## ADR-62: Try it yourself in GitHub Codespaces, and a demo video, while no server can be had
**Status:** Accepted (2026-11-22, by Mohit)
**Context:** going live (ADR-56) needs a server account. Oracle Cloud's sign-up refused every card tried (its checker declined them; the bank never saw an attempt), and Azure for Students, which needs no card, blocked the account at its automatic check, before anyone reviewed the student form. Both are outside the project's control.
**Decision:**
- **A button in the README opens the whole system in GitHub Codespaces**: the visitor's own private copy, running on their own free Codespaces hours, with fresh secrets made inside it. `.devcontainer/devcontainer.json` (the Ubuntu image pinned by digest; the Docker feature at an exact version, its digest recorded in `devcontainer-lock.json`) runs `deploy/codespaces-start.sh` every time the codespace starts; it builds and starts the same containers as a server (`deploy/compose.yaml`), with the same hardening and internal networks.
- **Only Caddy's settings differ.** GitHub's port forwarding provides HTTPS and keeps the port private to the person who opened the codespace, so there Caddy serves the site over plain HTTP behind it (`deploy/Caddyfile.codespaces`, chosen by `deploy/compose.codespaces.yaml`) and never asks Let's Encrypt. The site's rules (the API route, the page's security policy, HSTS, no Server header) live once, in `deploy/site.caddy`, which both setups import. GitHub's forwarding rewrites every request's Origin (and Host) to `http://localhost:80`, as a real codespace showed (its first login was refused), so in a codespace the gateway also accepts that Origin; the cross-site check still refuses other websites, because the browser's own `Sec-Fetch-Site` header passes through untouched and "cross-site" there is refused whatever the Origin says, and the login cookies are `SameSite=Strict`.
- **CI checks it**: both Containers jobs also start the system with the codespace's start script and run `deploy/codespaces-check.sh` (the page and its headers over HTTP, the public demo mode, the cross-site check with a control and as GitHub delivers requests, Caddy as an ordinary user with the Codespaces settings, only port 80 published).
- **A short demo video** at the top of the README, for people who will not start anything.
- **The server setup stays** (ADR-54, ADR-56 and the ARM check): if a hosting account works later, going live is step 19f.

**Why:** the system can still be tried for real, by anyone with a GitHub account, at no cost to the project and with nothing to keep running; the video covers everyone else.
**Alternatives considered:** Cloudflare Tunnel from the laptop (up only while the laptop is on); Render or Hugging Face Spaces (they sleep, lose the database, or run a single container); paid hosting.
**Trade-offs:** the first start takes about 10 minutes, because it builds everything; it uses the visitor's free Codespaces hours (a 2-core machine counts 2 core-hours an hour, of 120 a month on a free account) and storage until they delete it; the Docker engine inside the codespace is the one the pinned feature installs at creation (the feature is pinned, not the engine). Inside a codespace the Origin no longer says which site sent a request (GitHub rewrites it), so the cross-site check rests there on `Sec-Fetch-Site` and the `SameSite=Strict` cookies, both checked in CI.

## ADR-63: Measuring each round of detection fixes on sets written before it
**Status:** Accepted (2026-11-26, by Mohit: a second held-out set written first, an independent set of his own, synthetic rather than real data, and keeping the fixes after they did not help on fresh data)
**Context:** the first held-out set (ADR-53) caught 12 of 20 attacks. Its misses were published and then read to plan step 22's fixes, so it could no longer measure them fairly.
**Decision:**
- **Each round of detection changes is measured on sets written before the changes and run once after them.** The order is visible in git: the second held-out set (40 incidents, 20 attacks, `agent/tests/evaluation_heldout2.py`) was committed and pushed before any change. Its incidents were only checked for form until the changes were frozen.
- **An independent set**: 24 incidents (12 attacks, 12 harmless; emails and calls) chosen by Mohit, who does not write the detectors, and worded with ChatGPT. Nobody working on the detectors saw them until the changes were frozen; they were copied in with only the rupee sign, reserved phone numbers and source labels added (`agent/tests/evaluation_independent.py`).
- **Synthetic, not real, data.** Real public collections were considered: the Nazario phishing corpus (real phishing emails, CC BY 4.0), the RBA login dataset (33 million anonymised sign-ins with account-takeover labels, CC BY 4.0, but generated IP addresses) and the SpamAssassin harmless emails (2002, no licence). None covers phone calls, none can be committed (so CI could not check the result), and the emails are mostly old bulk phishing rather than the targeted attacks Casewright is for. Measuring on them is listed as future work.
- **Step 22's changes**: wider credential, bank-detail, payment and prompt-injection wording, and five new findings (`SIG-PAYMENT-CHANGE`, `SIG-ADVANCE-FEE`, `SIG-TOO-GOOD`, `SIG-ENABLE-CONTENT`, `SIG-APP-LINK`), each a general rule about what an attack does, made by looking only at the development and first held-out sets. Every rule has a test that must fire and one that must not, and 11 mutation checks.
- **The result, published as it came out:** on the sets the fixes were made from, 8 more attacks caught and no new false alarm; on the two fresh sets, no more attacks caught and two new false alarms. All together, the fresh sets give 13 of 32 attacks caught (41%) and 6 of 32 false alarms (19%). These are the numbers quoted from now on; the "before" measurements are recorded in `agent/tests/evaluation.py`, since they cannot be recomputed.
- **The fixes are kept** (each describes a documented attack, and two false alarms is little evidence either way), and the two new false alarms are not fixed in the same step: fixing them after reading them would make the fresh sets flattering too. The next round needs a fresh set of its own.

**Why:** a test only says something if it could have come out badly. This one did, and the report shows it.
**Alternatives considered:** fixing and re-measuring on the first held-out set (quick, flattering); real public data (above); reverting the fixes because they did not help on fresh data (Mohit chose to keep them).
**Trade-offs:** the quoted detection rate falls from 60% to 41%: not because the agent got worse, but because the test is harder and cleaner. The second held-out set has the same author as the detectors; the independent set removes that for 24 incidents, but AI-written wording states warning signs more plainly than real attackers do. 32 attacks and 32 harmless incidents give wide ranges (26% to 58% caught). The lesson for the next round: more keywords catch the scams they were written for; phone calls in particular start with almost no evidence, so the next improvement should be in how evidence adds up, measured on a fresh set.

## ADR-64: A stranger asking for something counts for more than its parts
**Status:** Accepted (2026-11-27, by Mohit: the design, agent only, approved before it was built; a third held-out set written and pushed first)
**Context:** the step-22 fresh sets (ADR-63) showed that more keyword rules did not help on new incidents, and that phone calls were the weakest kind. A call starts with almost no evidence: an unknown number adds 5, so a single clear request (for bank details, 25; for a fee, 20) stayed under the line of 30. The risk score treats findings as independent (noisy-OR, ADR-43), but on a call they are not: a request means much more from a stranger than from someone the person knows. Every scam call the seen sets missed ended with the caller asking for something; the harmless calls asked for nothing, or the money went the other way ("we'll pay by wire transfer").
**Decision:**
- **A new finding for the request itself, `SIG-SEND-MONEY`** (weight 25): pay, send, transfer, deposit, move or return money, an amount with a currency, a fee or a balance; "send it back to this number"; "the payment goes there". Not when the money comes to the reader ("we'll pay", "I will transfer"), not after "never", "not" or "don't", and a bare number is not an amount ("send the report by 5").
- **A combination finding, `BASELINE-STRANGER-ASKS`** (weight 30), made by the baseline check: the caller's number is not one the person knows, and the caller's own lines ask for something. The kinds of request are listed once, in `patterns.ASKS`: money, a one-time code, a password, card or bank details, a payment change, an advance fee, remote-access software, or an app from a link. A mention of a way to pay (gift cards, a wire transfer) is not a request. When the transcript names its speakers ("Caller: ..."), only the caller's lines count; otherwise all of it. Only which kinds of request were found are recorded, never the caller's words.
- **No change to the formula.** The interaction is expressed as a finding of its own, so the risk score, the gateway's `RiskScore` and the shared golden file stay as they are, and the report explains it in plain words like any other finding. The gateway re-checks it like every finding (ADR-5).
- Emails and sign-ins are not changed: for emails, "a new sender asking for a code" is what the measured false alarms already look like (real banks sending one-time codes).
- **Measured as ADR-63 requires:** a third held-out set (40 incidents, half phone calls, `agent/tests/evaluation_heldout3.py`) was committed and pushed before any change, checked for form only, and run once after the change was frozen. Before and after numbers are recorded in `agent/tests/evaluation.py`.
- **The result, published as it came out:** on the third held-out set, attacks caught rose from 3 to 8 of 20 and phone-call scams from 0 to 3 of 10, with the same 2 false alarms (none on calls). On the seen sets it was designed from: 9 more attacks caught (calls 16 to 24 of 25), no new false alarm.

**Why:** the change describes how phone scams work (a stranger who wants something), not the wording of any example, and it helped on incidents it was not made from.
**Alternatives considered:** changing the formula (an interaction term in the risk score: harder to explain, and the Java and Python sides and the golden file would all change); raising the unknown-caller weight (every harmless call from a new number would come closer to the line); more phrasings of requests (step 22 showed this does not generalise).
**Trade-offs:** the combination only works when a request is recognised, and recognising one still relies on wording. All seven fresh scam calls it missed asked in words no rule knows ("read the three small numbers on the back", "press approve and enter your PIN"). Recognising what a caller asks for, rather than matching words, is the next problem. Harmless money talk with someone who is not in the person's contacts (a friend asking for their share of a bill, a landlord) could now be flagged; the fresh set had such calls and raised no false alarm, but that is 10 calls.

## ADR-65: Recognising a request by its shape, and advice that matches it
**Status:** Accepted (2026-11-28, by Mohit: the design approved before it was built; a fourth held-out set written and pushed first)
**Context:** ADR-64 made a stranger's request enough for a person to look, but only when a keyword rule recognised the request. All seven scam calls the third held-out set still missed asked in words no rule knew ("read the three small numbers on the back", "just tap approve", "release Rs 6,50,000 to the account"). Separately, the employee's advice for every phone scam talked about one-time codes, even when the caller wanted money.
**Decision:**
- **A request is recognised by its shape** (`agent/app/request_shape.py`): the caller's lines are cut into clauses (sentences, commas, "and", "then"), and a clause counts when it starts as an instruction to the listener ("Please ...", "Just ...", "you need to ...", "can you ...", "I need you to ...") and pairs a request verb with something valuable. Five kinds: money (an amount, the money itself, or "it" sent to someone else's account), a code, private details (a PIN, card numbers, Aadhaar, date of birth, a password), approving a prompt, installing an app.
- Warnings and promises ("don't pay any fee", "we'll never ask you to read out a code", "I'll send it") never start as an instruction, so they need no word lists of their own. Paying cash or at a counter is not a request a phone scam can collect.
- **It feeds only `BASELINE-STRANGER-ASKS`** (ADR-64): the keyword rules, their weights, emails and the risk formula are unchanged, so the gateway needed no change. `patterns.ASKS` now maps each keyword rule to a kind, and the baseline check records the kinds found (`callerAsksFor`), never the caller's words.
- **The finding and the advice say what was asked.** The finding reads "asks them to send money and read out a code"; the employee's "what to do" has one line per kind (at most three), between a fixed first and last line; the analyst's next steps follow the same kinds. A phone scam with no recognised request keeps general advice.
- **Question forms are left out on purpose** ("what's your current password?"): no seen call asked that way, and the author of the fourth held-out set knew some of its calls would. Adding them would have let knowledge of the test into the rules.
- **Measured as ADR-63 requires:** a fourth held-out set (40 incidents, half phone calls, `agent/tests/evaluation_heldout4.py`) was committed and pushed before any change, and run once after the change was frozen (28 of 28 deliberate breakages caught by a named test first).
- **The result, published as it came out:** on the fourth held-out set, phone scams caught rose from 0 to 2 of 10 and all attacks from 4 to 6 of 20, with the same 3 false alarms (2 on calls, both from earlier keyword rules). On the seen sets it was designed from: 8 more attacks caught (calls 27 to 35 of 35), no new false alarm.
- **Mohit's own 10 calls** (`agent/tests/evaluation_heldout5.py`), sent after the change was frozen, committed and pushed, then run once: 3 of 5 scams caught and no false alarm, exactly as before the change. The two misses asked with a question ("can we get you mpin") or to click a payment link, neither of which is a shape.

**Why:** the structure of a request (who is told to act, and on what) describes how every phone scam ends, independent of any example's words; and advice that names the wrong danger teaches people to skim it.
**Alternatives considered:** more keyword phrasings (step 22 showed they do not generalise); letting the AI model decide what was asked (its output is untrusted, ADR-44, and the measured number must be the rule engine's, which CI checks); applying the shapes to emails too (the email misses are about links, not spoken requests, and harmless emails often contain instructions).
**Trade-offs:** the shapes still rest on lists, of request verbs and of valuable things, and the fresh set showed it: five of the eight missed scams used a verb or object outside them ("put your PIN", "clear it today", "tell me those numbers") or put the verb too far from its object; two asked with a question; one never phrased the demand as an instruction. A stranger asking for money with an amount in the same clause now always counts, so harmless requests from unknown numbers (a friend asking for their share of a bill with the amount) can be flagged. The keyword rule `SIG-SEND-MONEY` does not know about paying in person, so "pay Rs 499 at the door" still counts through it.
**Corrected (2026-11-30):** neither fresh set was as blind as first published. The fourth set's author also wrote the change, and while writing it opened the set's description, its first emails and the names of three scam calls. Mohit's calls were first described as written after the freeze without seeing the design; by Mohit's account they were written before reading it, but the design had been shown by the time they were sent and nothing recorded dates the writing. One miss (`held4-call-sim-5g-upgrade`) was blamed on cutting at "and"; it is missed without any cutting too. No number changed.

## ADR-66: Analysts record what an incident really was
**Status:** Accepted (2026-11-28, by Mohit: two parts, the gateway first; answers can be changed; demo incidents counted apart; no free text)
**Context:** every accuracy number so far (ADR-53 to ADR-65) comes from made-up incidents with known answers, written by the project's authors. Real use gives a better source: the analyst who looks at an incident knows, or learns, what it really was. Without a place to record that, the system cannot learn how often it is right on the incidents it actually sees.
**Decision:**
- **One answer per analyst per incident:** `attack` or `harmless`, stored in `incident_feedback` (migration V10). Analysts and admins may answer, checked by the server; viewers may only read. Answers are accepted only once the investigation has a verdict.
- **A changed mind replaces the answer**; answering the same again changes nothing. Every answer that changes something goes in the audit log with who gave it, the answer and the verdict at the time, and nothing else. Because it is audited with the incident, the live feed (ADR-49) tells open dashboards.
- **The summary** (`GET /api/feedback/summary`) compares answers with what the system did: caught (attack, sent to a person), missed (attack, closed), false alarm (harmless, sent to a person), correctly closed (harmless, closed). "Sent to a person" means any status but `closed`, the same decision the evaluation measures. Each incident counts once, by its latest answer; incidents where analysts disagree are counted as disputed.
- **Real incidents are counted apart from made-up ones.** Only incidents submitted through the API count as real; demo scenarios and red-team runs are shown separately, so practice answers (including the public demo's shared account) cannot change the real numbers.
- **No free text.** A comment field would be a place for attacker-written or personal text to enter storage and the audit log (ADR-46); two fixed answers are enough to measure accuracy.
- **In two steps:** the gateway first (25a), then the dashboard (25b, 2026-11-30): the question on every incident that has a verdict, above its tabs, and the numbers on the Overview.
- **The dashboard hides colleagues' answers until you have given yours,** so that the first answer does not pull the next ones along and make agreement look better than it is. This is a nudge, not a control: the API returns every answer to anyone logged in.
- **The card folds once you have answered,** to your answer and "Change my answer" (the first version kept both buttons open and looked unanswered in a real run).
- **The dashboard shows counts, not percentages:** a percentage of a few answers looks surer than it is.

**Why:** it turns everyday use into the measurement the made-up sets cannot give, with the same controls as approving actions (a server-side role check, an atomic write, an audit entry), and keeps practice runs out of the real number.
**Alternatives considered:** a "right / wrong" button on the verdict (it records agreement but not the truth, so a later change of verdict could not be re-scored); one answer per incident, first one wins (a mistaken first click could never be corrected); a free-text reason (useful, but a new path for untrusted text); counting demo incidents in (made-up scenarios with known answers are what the measurement is meant to move beyond).
**Trade-offs:** an analyst's answer is a judgement, not proof, and analysts mostly see what was flagged, so the missed box fills slowly unless closed incidents are reviewed too (ADR-68). Deleting a user deletes their answers (the audit log keeps the history). With few answers, the numbers are as uncertain as the small evaluation sets. "Real" means submitted through the API, which cannot tell a genuine incident from a sample: `scripts/try-incident.ps1` submits made-up ones the same way, so answers about those count as real (closed by ADR-67).

## ADR-67: An incident counts as real only if it is about a real person
**Status:** Accepted (2026-12-01, by Mohit: "by person", approved before it was built). Changes what ADR-66 counts as real.
**Context:** ADR-66 counted every incident submitted through the API as real. But the only people the system can add are the three fictional employees (`DemoIdentities`), so every incident so far is about someone made up, however it was sent, and samples from `scripts/try-incident.ps1` counted as real.
**Decision:** in the feedback summary, an incident is real only if it came through the API **and** is not about one of the fictional employees. Everything else is made up: demo scenarios, red-team runs, and anything about those three. The names come from `DemoIdentities`, the one place they are defined. The Overview says why the real count is empty.
**Why:** it describes what "real" means instead of trusting a label. It needs no change to the request, no migration, corrects old incidents too, and nobody can forget to set it.
**Alternatives considered:** a "sample" mark sent with the request (old incidents stay wrong, and forgetting it counts as real); leaving it as a documented limit (the number would keep a name it does not deserve).
**Trade-offs:** on a development machine and on the demo, the real count stays at 0 until real people can be added, which nothing does yet. A genuine employee with exactly one of the three identities (such as `priya.sharma`) would be counted as made up; a real installation would have to change the list.

## ADR-68: A few closed incidents are offered for review
**Status:** Accepted (2026-12-02, by Mohit, before it was built)
**Context:** an incident with a benign verdict is closed without a person looking. People open what was flagged, so almost every answer (ADR-66) is about a flagged incident, and "missed: 0" may only mean that nobody looked (selection bias).
**Decision:**
- **The Overview offers up to 3 closed incidents nobody has judged** (`GET /api/feedback/review`), to analysts and admins, checked by the server. Once anyone answers, the incident leaves and another takes its place.
- **The gateway chooses, in a shuffled but fixed order:** by a hash of the incident number, the same for everyone and for every request.
- **The summary counts closed incidents nobody has judged**, real ones apart from made-up ones, beside the missed ones.
- **Nothing is stored:** no migration, and no audit entry, because it only reads. The answers are stored and audited as before.

**Why:** a fresh shuffle for each request would let people refresh until an incident looked interesting, which brings the bias back. The gateway chooses because the dashboard only has the newest 100 incidents and does not know which are judged. "Missed 0" means something different with 38 unjudged than with none.
**Alternatives considered:** a new shuffle each time (above); the newest closed ones first (older ones would never come up); a stored sample (a table, for something a hash does); a miss rate (below).
**Trade-offs:** answers from the review and ones people chose themselves are counted together, so the numbers do not give a miss rate. The person judging sees the verdict, as they need the evidence, and knows the incident was closed as safe, which may sway them. The order can be worked out from the incident numbers, so someone who knew them could tell which are reviewed next; nobody chooses their incident's number, and everything stays in line until it is judged. Answering "attack" does not reopen the incident. Until real people can be added, only made-up incidents are offered.
