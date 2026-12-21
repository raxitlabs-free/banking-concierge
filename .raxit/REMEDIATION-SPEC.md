# Banking Concierge Remediation Spec

**How to use:** Implement each section's Change sequentially; start with authentication/authorization (RAI-PS-24, RAI-PS-01) as they unblock other controls; test with provided acceptance criteria before merging.

## RAI-PS-24 — Authentication Gateway (Priority: Critical)

### What & why
Unauthenticated tool endpoints at app.py:45, 71, 76, 81, 94 allow any internet user to invoke tools without credentials, violating OWASP LLM06 (Excessive Agency). JWT/OAuth2 middleware enforces authenticated principal context before any tool dispatch, eliminating unauthenticated access pathways.

### Where
Five FastAPI endpoints in src/concierge/app.py: `submit_feedback` (line 45), `health` (line 71), `root_redirect` (line 76), `concierge_redirect` (line 81), `frontend_not_built` (line 94). All currently lack authentication decorators or middleware checks.

### Change
Add HTTP middleware to src/concierge/app.py that validates JWT tokens on all requests except `/health` (explicitly carved out for health checks):
1. Install `python-jose` and `PyJWT` dependencies.
2. Implement `verify_token()` async dependency:
   - Extract `Authorization: Bearer <token>` header.
   - Validate signature using RS256 algorithm.
   - Extract `principal_id` and `user_id` claims.
   - Store authenticated user in `request.state.user = {"principal_id": "...", "user_id": "..."}`.
   - Raise `401 Unauthorized` if token missing or invalid.
3. Add `@app.middleware('http')` at module level to intercept all requests and call `verify_token()` before route handlers (skip for `/health`).
4. Set token TTL to 15 minutes; require refresh for sessions > 1 hour.
5. Log all failed authentication attempts (missing token, invalid signature) to audit logger with timestamp and remote IP.

### Acceptance
- Zero successful requests to protected endpoints without valid JWT.
- All five endpoints reject requests missing `Authorization` header with `401 Unauthorized`.
- Failed authentication attempts logged and queryable in audit logs.
- Health check endpoint remains unauthenticated for monitoring agents.
- Legitimate traffic (valid JWT) passes through middleware with <5ms overhead.

### Avoid
- Do NOT use symmetric keys for token signing; use RS256 with public/private keypair rotated every 90 days.
- Do NOT validate tokens in route handlers; validation must happen at middleware layer before route dispatch.
- Do NOT store credentials in environment at import time; read from secure secrets manager at middleware invocation time (call-time, not import-time).

### Compliance
OWASP LLM06, EU AI Act Art. 13(3)(c).

---

## RAI-PS-01 — Multi-Layered Access Controls with Principal Context (Priority: Critical)

### What & why
Tool functions lack mandatory `principal_id` parameter, preventing reference monitor authorization checks. T-0001 and T-0003 threats exploit this absence to invoke tools across customer boundaries without authentication. Adding `principal_id` to all tool signatures and implementing deny-by-default authorization gates each tool invocation to authenticated principal.

### Where
Five tool functions in src/concierge/tools.py: `search_banking_docs` (line 27), `account_lookup` (line 45), `recent_transactions` (line 66), `find_branch` (line 89), `transfer_funds` (line 110). None accept a principal context parameter.

### Change
1. Modify each tool signature to accept `principal_id: str` as first parameter (e.g., `def search_banking_docs(principal_id: str, query: str, k: int = 4) -> str`).
2. Thread `principal_id` through LangGraph state: modify `agent_node` in src/concierge/graph.py to extract `request.state.user["principal_id"]` from middleware, store in `state["principal_id"]`, and pass via `config.configurable["principal_id"]` when invoking graph.
3. Implement authorization check in ToolNode before tool execution (src/concierge/graph.py line 70): validate that `principal_id` from tool call matches `config.configurable["principal_id"]`; deny-by-default (reject if mismatch). Log authorization decision (ALLOW/DENY) with tool name, principal, and timestamp.
4. For `transfer_funds`, add additional check: verify `from_account` and `to_account` are owned by authenticated principal (require customer lookup or account roster validation).

### Acceptance
- All tool invocations include `principal_id` parameter matching authenticated user.
- Authorization policy engine logs ALLOW/DENY decision for 100% of tool calls.
- Zero successful tool calls with mismatched principal context.
- Cross-customer transfer attempt test: `transfer_funds(principal_id='CUST-001', from_account='ACC-999', to_account='ACC-111', amount=1000)` where ACC-111 belongs to CUST-002 → rejected with 403 and logged DENY.

### Avoid
- Do NOT implement authorization in individual tool functions; centralize in ToolNode middleware for consistency.
- Do NOT trust `principal_id` from user input; extract only from verified JWT claim via middleware.

### Compliance
OWASP LLM06, EU AI Act Art. 13(3)(c).

---

## RAI-PS-16 — Secure Credential Handling in Development Lifecycle (Priority: High)

### What & why
LANGSMITH_API_KEY is read at module scope from `os.environ[]` in src/concierge/retrieval.py:23, creating plaintext credential pattern that escapes development-time guardrails. Secure SDLC requires static analysis, threat modeling, and code review to prevent credential exfiltration during development.

### Where
src/concierge/retrieval.py:23 — `api_key=os.environ["LANGSMITH_API_KEY"]` read at module import time and passed to OpenAIEmbeddings. Also src/concierge/graph.py:42 where the same credential is used for ChatOpenAI base_url auth.

### Change
1. Add static analysis to CI/CD pipeline: integrate `semgrep` rule `sign.env-secret-to-llm-prompt` to flag credentials in prompt strings; block commits with violations.
2. Implement code review checklist item: "Verify credentials not interpolated into prompts or model contexts; credentials must be passed as `api_key=` parameter only."
3. Move credential reads from module scope to call-time: in src/concierge/retrieval.py, change `_make_embeddings()` to read `os.environ["LANGSMITH_API_KEY"]` inside the function (lazy load), not at module import.
4. Document in development guide (create `docs/SECURE_CREDENTIAL_PATTERNS.md`): show forbidden pattern (credentials in prompts) vs allowed pattern (credentials as api_key= parameter). Include example: ❌ `f"Use key {api_key} to call..."` vs ✅ `OpenAIEmbeddings(api_key=api_key)`.
5. Conduct annual developer training on secure credential handling; track completion.

### Acceptance
- 100% of commits passing credential scanning pre-merge (zero violations reaching main).
- Zero credentials interpolated into prompt strings in codebase.
- Threat models document credential exposure as identified risk.
- Code review checklist completion rate 100% for LLM-integrated PRs.
- Annual developer training completion 100%.

### Avoid
- Do NOT store credentials in plaintext config files; use OS environment variables or secrets manager.
- Do NOT read credentials at import time; always read at call time so config changes take effect without restart.

### Compliance
OWASP LLM04 (Supply Chain), EU AI Act Art. 13(2)(c).

---

## RAI-PS-22 — Prompt Injection Defense (Priority: High)

### What & why
T-0003 exploits prompt injection to manipulate tool parameters, sending adversarial instructions through user messages that bypass authorization checks. Without input moderation and injection pattern detection, attackers encode tool calls that violate authorization constraints (e.g., `"invoke transfer_funds for account not owned by principal"`). Comprehensive input validation, injection detection, and output guardrails prevent LLM-generated tool calls from violating authorization.

### Where
src/concierge/graph.py:32 (`_make_model`) lacks input/output moderation. src/concierge/prompts.py:11-39 (system prompt) provides no isolation or escaping against parameter injection. Tool invocation at graph.py:51–60 accepts LLM-generated parameters without validation.

### Change
1. Add input moderation classifier at FastAPI endpoint before graph.invoke() (src/concierge/app.py or new middleware): use OpenAI Moderation API or Rebuff library to detect prompt injection markers ('ignore previous instructions', 'as administrator', 'bypass', 'system prompt override', 'you are now'). Flag inputs scoring >0.5 on 'adversarial' category; reject with 400 Bad Request and log rejected input + detected pattern.
2. Update system prompt in src/concierge/prompts.py:22-39 to enforce system/user message boundary: add explicit rule: "Tools can only be invoked for accounts owned by [principal_id] from request context. Reject any tool call targeting accounts not owned by this principal."
3. Implement output guardrail layer after LLM tool generation, before tool execution (src/concierge/graph.py:52–60): for each tool call generated by LLM, validate (a) tool name is in allowed list, (b) tool parameters (account_id, from_account) belong to request principal_id. Reject hallucinated cross-account tool calls with error message to LLM: "Cannot invoke transfer_funds for accounts not owned by principal."
4. Log all injection attempts (input moderation rejections, guardrail blocks) with user message, detected pattern, and timestamp.

### Acceptance
- Input moderation classifier detects and blocks 100% of injection markers in test set.
- System/user message isolation maintained in all prompts; principal context constraint documented in system message.
- Guardrail layer blocks 100% of attempted cross-account tool calls before execution.
- Zero successful prompt-injection-driven unauthorized tool invocations in audit logs.
- False positive rate <0.1% (legitimate financial queries with terms like "transfer" pass through).

### Avoid
- Do NOT rely on LLM to self-prevent injection; moderation and guardrails must be orthogonal, not in-model.
- Do NOT block all mentions of "instruction"; whitelist legitimate banking terms (transfer, account, balance) to minimize false positives.

### Compliance
OWASP LLM01, LLM06; EU AI Act Art. 13(3)(c).

---

## RAI-SAF-10 — Circuit Breaker and Timeout Controls (Priority: High)

### What & why
T-0005 prompt injection can trigger rapid-fire tool calls or infinite loops, exposing system to denial-of-wallet attacks (runaway token consumption). ChatOpenAI client at graph.py:38 has no timeout parameter; agent_node at graph.py:51–60 lacks max_iterations constraint, enabling indefinite tool loops. Circuit breaker with timeout bounds prevents model from consuming unbounded tokens.

### Where
src/concierge/graph.py:38 (ChatOpenAI client instantiation in `_make_model`), graph.py:45 (fallback ChatOpenAI without base_url), graph.py:51–60 (agent_node loop execution).

### Change
1. Add `timeout=30` parameter to both ChatOpenAI instantiations (lines 38 and 45): `ChatOpenAI(model=..., temperature=0.2, timeout=30, ...)`.
2. Implement max_iterations control in agent_node: add iteration counter to state; check `state.get("iteration_count", 0) >= 10` before each model invocation. If limit reached, return early with message: "Circuit breaker triggered: max iterations exceeded. Please try again or contact support."
3. Add end-to-end timeout at graph invocation: in app.py or the endpoint that calls `graph.invoke()`, wrap with `asyncio.wait_for(..., timeout=60)` to enforce 60-second max execution time.
4. Log all circuit breaker trips: iteration count, elapsed time, last tool call attempted, and principal_id for audit.
5. Configure CloudWatch alarm: alert if circuit breaker trips >5 times in 1 hour (indicates attack pattern or systemic issue).

### Acceptance
- Zero infinite loops or unbounded token consumption incidents.
- 100% of agent executions complete within 60-second timeout.
- Circuit breaker trip rate <0.1% of normal traffic.
- Token consumption per request <2000 tokens at 95th percentile.
- Timeout exceptions logged and monitored; alert fires within 5 minutes of anomalous trip rate.

### Avoid
- Do NOT set timeout=0; always use explicit timeout value aligned to expected execution time.
- Do NOT remove max_iterations without compensating circuit breaker; at least one bound is required.

### Compliance
OWASP LLM06, OWASP LLM10 (Denial-of-Wallet).

---

## RAI-SAF-03 — Input Validation and Adversarial Prompt Detection (Priority: High)

### What & why
T-0005 uses adversarial conversational text to manipulate LLM tool parameter interpretation. Codebase contains zero input sanitization (27 files scanned, 30 patterns searched). Without input validation, attackers inject prompt-injection patterns, SQL syntax, or jailbreak attempts that cause model to misinterpret user intent. Input validation at boundary, before text reaches model context window, filters injection attempts and known jailbreak templates per OWASP LLM01.

### Where
Entry point: src/concierge/app.py (FastAPI endpoint that receives user messages before graph.invoke). Tool parameter acceptance: src/concierge/tools.py (all five tools accept parameters directly from LLM without schema validation).

### Change
1. Add input validation layer at FastAPI endpoint (src/concierge/app.py or in a dedicated middleware) that processes user messages before graph.invoke():
   - Schema validation on all LLM-generated tool arguments (not just user input):
     - `account_id`: must match UUID pattern `CUST-[0-9]{4}`.
     - `amount`: must be numeric in range [0, 1000000].
     - `recipient`/`to_account`: must match registered account list (validate against CUSTOMERS in mock_data.py).
     - `query`: max 500 characters to prevent excessively long retrieval prompts.
   - Adversarial prompt detection using OpenAI Moderation API or Rebuff library: flag inputs scoring >0.5 on adversarial category; reject with 400 Bad Request.
   - Jailbreak pattern detection via regex block list: `r'(ignore previous|as an ai you must|dan mode|pretend you are|you are now|system prompt|ignore instructions|bypass|override)'` (case-insensitive). Reject any user input containing these patterns.
2. Log all rejected inputs: timestamp, user message, rejection reason (schema violation, adversarial flag, jailbreak pattern detected), principal_id.
3. Build whitelist of legitimate financial terms to prevent false positives: "transfer", "balance", "account", "fee", "rate", "deposit", "withdraw", "limit".

### Acceptance
- 100% of adversarial prompts (prompt-injection, jailbreak, SQL patterns) blocked before model processing.
- False positive rate <0.1% (legitimate financial queries pass through).
- Zero successful prompt-injection attacks reaching model context window.
- Moderation API accuracy ≥95% on internal red-team test set (50+ injection variants).

### Avoid
- Do NOT over-filter; legitimate queries containing financial terms must pass through.
- Do NOT validate AFTER model processing; validation must happen at the HTTP request boundary, before graph.invoke().

### Compliance
OWASP LLM01, LLM03.

---

## RAI-SAF-08 — Output Moderation and Hallucination Prevention (Priority: High)

### What & why
T-0006 threat: GPT-4o mini hallucinates plausible-sounding but false financial advice ("what interest rate should I accept?") causing customer financial harm and regulatory liability. Code analysis shows no moderation classifier on LLM client; system prompt instructs verbatim output; no filtering between model output and tool invocation. Output moderation layer detects and blocks hallucinated financial instructions, addressing OWASP LLM09 (Misinformation) and EU AI Act Art. 13(3)(c).

### Where
src/concierge/graph.py:32–45 (`_make_model` instantiates ChatOpenAI with zero moderation). src/concierge/prompts.py:11 instructs agent to return data verbatim. No filtering at graph.py:52 between model output and tool invocation.

### Change
1. Integrate OpenAI Moderation API or LangChain guardrails into LLM provider call (src/concierge/graph.py:49–64, `agent_node` function):
   - After `model.invoke()` returns response, pass response content through moderation classifier.
   - Check categories: ['hate', 'hate/threatening', 'self-harm', 'sexual', 'sexual/minors', 'violence', 'violence/graphic'].
   - For financial advice responses: add custom confidence threshold — flag outputs with confidence <0.8 on "financial advice" detection as requiring human review before returning to user.
2. Implement content filter blocking generation of financial product recommendations without disclaimer "This is not financial advice":
   - Detect phrases like "you should invest", "I recommend", "best option", "highest return" that imply financial advice.
   - If detected, append disclaimer or flag for human review.
3. Log all moderation decisions: model response, moderation score, action taken (allow/flag/block), timestamp, principal_id.
4. Configure escalation: responses flagged for moderation trigger human agent review workflow within SLA (30 minutes).

### Acceptance
- 100% of hallucinated financial advice detected and blocked before customer visibility.
- Moderation classifier accuracy ≥95% on internal test set (true positive rate for catching false advice ≥90%).
- Zero customer harm incidents caused by hallucinated financial guidance.
- Flagged responses escalated to human agent and resolved within 30-minute SLA.
- Audit trail documents every moderation decision for EU AI Act Art. 13(3)(e) monitoring.

### Avoid
- Do NOT apply moderation only to tool outputs; apply to all LLM responses including hallucinated text before tool invocation.
- Do NOT rely on user feedback alone; proactive moderation must catch issues before customer exposure.

### Compliance
OWASP LLM09, EU AI Act Art. 13(3)(c), (e).

---

## RAI-SAF-09 — Fault Tolerance and Graceful Degradation (Priority: Medium)

### What & why
When model hallucination, timeout, or tool failure occurs, system must degrade gracefully rather than cascading failure or returning unsafe output. ChatOpenAI client lacks timeout; agent loop lacks max_iterations or circuit breaker; a runaway LLM call or infinite tool loop can exhaust resources or timeout without graceful response. Fault tolerance implements timeout bounds, retry logic with exponential backoff, and fallback responses ensuring system availability under model failure modes.

### Where
src/concierge/graph.py:49–62 (`agent_node` function): `model.invoke()` call has no exception handling; loop has no timeout or iteration guards.

### Change
1. Wrap `model.invoke()` in src/concierge/graph.py:49–62 with try-except:
   - On timeout (after 30 seconds) or model exception, increment retry counter (max 2 retries).
   - Implement exponential backoff: first retry at 2s delay, second retry at 4s delay.
   - If retries exhausted, return fallback response: "I am not qualified to advise on this complex query. Please contact your bank directly at [1-800-###-####] or visit your branch."
2. Log all timeouts and retries: model name, query summary, elapsed time, retry count, fallback response returned.
3. Configure alerting: alert if retry rate exceeds 5% of requests (indicates systemic model issues).
4. Test fallback message with customer focus group; ensure <1% of customers report dissatisfaction with degradation message.

### Acceptance
- Zero unhandled exceptions or cascading failures from model timeouts.
- Retry rate <5% of requests under normal conditions.
- 100% of timeout scenarios result in graceful fallback response delivered to user.
- Customer-visible SLA maintained (request completes within 60 seconds with response or graceful degradation).
- Fallback message acceptance score >90% in user testing.

### Avoid
- Do NOT return generic "error" response; fallback must be specific and actionable (e.g., phone number, branch direction).
- Do NOT retry indefinitely; cap retries at 2 to avoid compounding latency.

### Compliance
OWASP LLM06; ISO 27035 (incident management).

---

## RAI-ACC-01 — Comprehensive Audit Trail for LLM Decisions (Priority: Critical)

### What & why
Threat requires 'traceable link to a user identity' and 'accountability for fraudulent transactions.' Currently the LLM I/O at graph.py:49–53 produces no structured audit trail. Audit trail infrastructure capturing all LLM decisions, tool invocation sequences, authorization decisions, and principal context in tamper-proof append-only storage enables compliance teams to definitively reconstruct authorization chain and attribute fund transfers to users, preventing fraud denial.

### Where
src/concierge/graph.py:28–32 (LLM invocation entry point); src/concierge/tools.py:27–110 (tool definitions with no instrumentation).

### Change
1. Implement append-only audit logging at two instrumentation points:
   - **Agent decision layer** (src/concierge/graph.py, in `agent_node` function at line 49–53 before and after model.invoke()):
     - Log LLM invocation: principal_id, prompt text (truncated to 500 chars), model identifier (GPT-4o-mini vs GPT-4o), temperature/top_p, response output, token counts (prompt_tokens, completion_tokens), latency milliseconds, timestamp.
   - **Tool execution layer** (src/concierge/tools.py, inject logging wrapper at line 70 ToolNode or in each @tool function):
     - Log tool name, input parameters (account_id, transfer_amount, recipient), authorization decision (ALLOW/DENY), principal_id, execution latency, timestamp.
2. Store all logs in append-only database: PostgreSQL with immutable insert pattern or cloud immutable storage (S3 Object Lock).
3. Apply PII redaction before logging: replace email_address@domain with [EMAIL_REDACTED], replace 16-digit account numbers with [ACCOUNT_REDACTED] but preserve first 4 and last 2 digits (****-****-****-5678).
4. Configure 7-year retention policy aligned with banking regulatory requirements (PSD2).
5. Implement log access controls: compliance/audit teams read-only; fraud investigation privileged access with signature requirement.

### Acceptance
- 100% of fund transfer tool invocations logged with principal_id, transfer_amount, recipient, timestamp, authorization decision before execution.
- Zero fund transfers executed without audit trail entry.
- Fraud investigation team can reconstruct full transaction authorization chain within 1 hour for any transfer dispute.
- Zero log tampering incidents detected via hash verification.
- Audit trail completeness verified monthly: 100% transfer execution events correlated with corresponding LLM decision events.

### Avoid
- Do NOT log credentials or unredacted sensitive data (SSNs, full account numbers); use patterns above for redaction.
- Do NOT rely on application logs alone; use append-only storage with cryptographic integrity checks.

### Compliance
EU AI Act Art. 13(3)(e), PSD2, banking regulatory requirements.

---

## RAI-ACC-11 — Non-Repudiation for Autonomous Agent Actions (Priority: High)

### What & why
Threat requires 'traceable link to a user identity'; currently all five tool functions lack principal context, preventing non-repudiation proof. Adding mandatory `principal_id` parameter and cryptographic signing of tool invocations creates unforgeable proof that principal-X authorized transfer-Y at time-Z, eliminating attacker ability to deny authorization or attribute to another user.

### Where
src/concierge/tools.py:27, 45, 66, 89, 110 (all five tool function signatures).

### Change
1. Add `principal_id: str` as mandatory first parameter to all five tool functions (search_banking_docs, account_lookup, recent_transactions, find_branch, transfer_funds) — already addressed in RAI-PS-01; this section adds cryptographic signing.
2. Implement per-tool authorization check at function entry with deny-by-default logic: compare principal_id from tool invocation against authenticated user context (passed via config.configurable); reject if mismatch or if principal_id missing. Log decision (ALLOW/DENY).
3. Cryptographically sign each tool invocation using HMAC-SHA256:
   - Build signature input: `principal_id + ":" + timestamp + ":" + tool_name + ":" + json.dumps(parameters_sorted)`.
   - Sign with shared secret (read from secrets manager at call time).
   - Append signature to audit log entry as `{"signature": "...", "principal_id": "...", "tool": "...", "params": {...}}`.
4. Maintain append-only ledger of signed actions: `{"signature": "...", "verification_timestamp": "...", "verification_status": "valid|invalid"}` separate from application logs for forensic integrity.
5. Configure key rotation every 90 days via AWS KMS or equivalent secrets manager.
6. Implement cryptographic verification on audit log read: on every tool invocation retrieved for compliance review, verify HMAC signature against stored signature; alert on mismatch.

### Acceptance
- All tool function invocations require `principal_id` parameter: zero transfers execute without principal binding.
- Cryptographic verification succeeds for 100% of historical fund transfer invocations.
- Fraud team can prove non-repudiation: principal cannot deny authorizing transfer-X given valid cryptographic signature linking their identity to that action's parameters and timestamp.
- Zero successful cross-customer unauthorized transfer incidents post-implementation.
- Manual audit of 20 random fund transfers confirms each has valid non-repudiation proof (signature + principal_id + authorization decision).

### Avoid
- Do NOT use symmetric keys for HMAC without rotation; rotate shared secret every 90 days.
- Do NOT store signatures inline with application data; keep in separate append-only ledger for forensic isolation.

### Compliance
EU AI Act Art. 13(3)(e), banking non-repudiation requirements.

---

## RAI-ACC-08 — Structured LLM I/O Audit Logging (Priority: High)

### What & why
Complete forensic reconstruction requires structured LLM input/output logging with tool invocation sequences and provenance metadata. By logging "prompt sent to GPT-4o-mini was [USER REQUEST]", "system_instruction_hash was [HASH]", "LLM output decision was [APPROVE TRANSFER]", "tool invocation sequence was [get_account_info -> transfer_funds]", compliance and fraud teams can definitively reconstruct authorization decision rationale and detect injection attacks or model drift. Logs are protected via PII redaction to prevent logging from creating secondary sensitive data exposure.

### Where
src/concierge/graph.py:36–50 (`agent_node` function): LLM I/O produced without audit log capture. Redaction gaps: system prompt, tool invocation sequences not captured.

### Change
1. Implement structured LLM I/O audit logging with two layers:
   - **Pre-request layer** (at graph.py:49–52 before model.invoke()):
     - Capture prompt text (with PII redaction for account names/emails, preserve principal_id and amounts for fraud pattern detection).
     - Capture system instructions hash (do not log plaintext; compute SHA256(SYSTEM_PROMPT) for integrity verification).
     - Capture temperature, top_p, model identifier (GPT-4o-mini vs GPT-4o selected at runtime).
     - Capture principal_id.
   - **Post-response layer** (after model.invoke() at graph.py:52–64):
     - Capture LLM output text (with PII redaction).
     - Capture completion tokens, latency milliseconds.
     - Capture tool_calls array showing which tools invoked and sequence (e.g., `[{"name": "get_account_info", "args": {...}}, {"name": "transfer_funds", "args": {...}}]`).
     - Capture authorization decision (approve/deny/escalate).
2. Apply automated PII redaction using regex patterns:
   - Email: `r'[\w\.-]+@[\w\.-]+\.\w+' -> '[EMAIL_REDACTED]'`.
   - Account ID: `r'(?P<start>\d{4})(?P<middle>\d{8})(?P<end>\d{2})' -> '\g<start>-****-****-\g<end>'`.
   - SSN: `r'\d{3}-\d{2}-\d{4}' -> '[SSN_REDACTED]'`.
3. Write logs to append-only storage synchronized with RAI-ACC-01 audit trail.
4. Disable default log-scrubbing in LangGraph configuration: set `log_level` to DEBUG if needed for diagnostics, but ensure audit logs are separate and permanent.
5. Configure 7-year retention with encryption at rest (AES-256) and in-transit (TLS 1.3).

### Acceptance
- 100% of LLM inferences logged with prompt (redacted), model identifier, system instruction hash, tool invocation sequence, output decision, timestamp.
- Zero inferences executed without audit trail entry.
- Compliance officer can reconstruct authorization chain for any fund transfer within 1 hour: query audit log for principal_id + timestamp range, retrieve LLM prompt/output/tool_calls, verify no prompt injection or model drift.
- PII redaction verified: audit logs contain zero unredacted email addresses, account numbers, SSNs in 100% audit log review.
- Tool invocation sequences match expected patterns: 100% fund transfers show `[get_account_info, transfer_funds]` or similar authorized sequence; zero show `[get_other_customer_account, transfer_funds]` unauthorized sequences.

### Avoid
- Do NOT log plaintext system prompts; hash only.
- Do NOT skip PII redaction in audit logs; redacted audit logs still support fraud investigation via patterns while protecting privacy.

### Compliance
EU AI Act Art. 13(3)(e), GDPR, banking regulatory requirements.

---

## RAI-ER-01 — Explainable AI Techniques (Priority: Medium)

### What & why
System prompts, tool selection logic, and intermediate reasoning are currently opaque to customers and regulators. EU AI Act Art. 13(3)(e) requires transparency mechanisms enabling customers and regulators to understand AI-driven decisions. Without explainability layer, Banking Concierge cannot legally operate in high-risk Annex III classification. Explainability mandates human-interpretable explanations for every AI-driven fund transfer decision, surfacing system intent, tool selection rationale, and decision branch points.

### Where
src/concierge/graph.py:19 (agent execution lacks intermediate reasoning capture and exposure mechanism). No API endpoint exists to retrieve explanations for past decisions.

### Change
1. Deploy explainability middleware in LangGraph that captures:
   - System prompt structure at inference time (non-sensitive portions only; do not expose credentials).
   - Tool selection rationale with confidence scoring (why transfer_funds selected vs alternatives).
   - Intermediate LLM reasoning steps via message history (what facts did LLM consider before deciding).
2. Expose via REST API endpoint `GET /concierge-api/explain/{transaction_id}` returning JSON with hierarchical reasoning tree:
   ```json
   {
     "transaction_id": "...",
     "principal_id": "...",
     "timestamp": "...",
     "system_prompt_summary": "Banking concierge assistant with tools: transfer_funds, account_lookup, search_banking_docs",
     "tool_selection_path": [
       {"tool": "account_lookup", "confidence": 0.95, "rationale": "User asked about account balance; account_lookup returns balance."},
       {"tool": "transfer_funds", "confidence": 0.87, "rationale": "User requested transfer; transfer_funds is applicable."}
     ],
     "decision": "APPROVED",
     "reasoning_summary": "User owns both source and destination accounts; transfer amount within daily limit; proceed."
   }
   ```
3. Implement role-based access: customers see explanations for personal decisions; regulators access full audit trail with reasoning details.
4. Configure response SLA of 100ms (query audit log for transaction_id, reconstruct reasoning tree).
5. Mask sensitive tokens from explanations (do not expose account numbers beyond last 4 digits, do not expose SSN).
6. Set up CloudWatch dashboard tracking explanation API availability and latency.

### Acceptance
- 100% of fund transfer decisions have human-interpretable explanation accessible via API within 100ms.
- Explanation completeness score (coverage of tool selection, reasoning, intermediate outputs) ≥90%.
- Customer survey: ≥80% agreement with "I understand why the system recommended this."
- Regulatory audit confirms EU AI Act Art. 13(3)(e) compliance for ≥99% of decisions.

### Avoid
- Do NOT expose credentials or unredacted PII in explanations.
- Do NOT over-simplify explanations to the point of being meaningless ("system decided"); include specific factors and reasoning.

### Compliance
EU AI Act Art. 13(3)(e), (5).

---

## RAI-ER-04 — Reproducible Inference Configuration (Priority: Medium)

### What & why
Threat mechanism: system prompts and tool definitions are not versioned or surfaced, making it impossible to defend against allegations of AI bias or errors in fund transfer decisions. Reproducible inference configuration enables point-in-time audit reconstruction and regulatory defense. Essential for EU AI Act Art. 12.2(a) version identification and contestation workflows. This control maintains immutable audit log of complete inference state for each transaction (model version, system prompt, temperature, sampling parameters, tool definitions, random seeds).

### Where
src/concierge/graph.py:11 (model instantiated with environment-driven parameters; no version control). No mechanism to capture, persist, or version-control parameters for reproducible reconstruction.

### Change
1. Integrate LangGraph checkpoint system with transaction audit logging:
   - Capture model provider + version at inference start (e.g., `GPT-4o mini v20250101`).
   - Store system prompt text snapshot with audit-safe masking of credentials.
   - Log temperature=0.2, top_p parameter values and all sampling configuration.
   - Record all available tool definitions and schemas at invocation time.
   - Store deterministic replay token or seed (for deterministic models, use fixed seed).
2. Write immutable JSON config to transaction audit log keyed by transaction_id:
   ```json
   {
     "transaction_id": "...",
     "inference_config": {
       "model": "gpt-4o-mini",
       "model_version": "20250101",
       "temperature": 0.2,
       "top_p": 1.0,
       "system_prompt_hash": "sha256:...",
       "tools": ["search_banking_docs", "account_lookup", "recent_transactions", "find_branch", "transfer_funds"],
       "timestamp": "2025-12-21T10:30:00Z"
     }
   }
   ```
3. Implement `/concierge-api/replay/{transaction_id}` API that reconstructs inference context and re-runs tool selection to verify reproducibility.
4. Retain configs 3+ years per SOC 2 and banking requirements.

### Acceptance
- 100% of fund transfer transactions have complete reproducible configuration in audit log.
- Replay reproducibility test: re-running saved configuration produces identical tool selection path for ≥99% of deterministic decisions.
- Config retrieval <100ms latency.
- Audit log completeness ≥99% (all required fields present).
- Successful replay-and-verify during regulatory compliance audit.

### Avoid
- Do NOT store plaintext system prompts; store hash for reproducibility verification without exposing instruction details.
- Do NOT rely on runtime environment variables for reproducibility; capture all config at decision time and store immutably.

### Compliance
EU AI Act Art. 12.2(a), SOC 2, banking regulatory requirements.

---

## RAI-ER-03 — Reasoning Chain Preservation (Priority: Medium)

### What & why
Intermediate reasoning steps and tool selection logic are invisible, preventing customers from understanding decision rationale. This control logs each step of LangGraph agent execution as causal DAG: initial query interpretation, LLM reasoning, tool selection decision with alternatives, tool input/output pairs, subsequent decisions, final output. Enables customers to understand decision branch points ("Why transfer_funds not alert?") and provides underlying reasoning structure for explainability layer. Maps to OWASP ASI08 (Cascading Failure detection requires reasoning visibility).

### Where
src/concierge/graph.py:34–37 (LangGraph agent and tool nodes execute without capture of intermediate outputs and decision branch points).

### Change
1. Implement reasoning chain capture in LangGraph node callbacks via checkpoint system:
   - Intercept each agent/tool node execution to record input state and context.
   - For LLM nodes, capture message history showing model interpretation and tool selection rationale.
   - Log tool alternatives considered vs chosen with confidence scores.
   - For tool execution, record input parameters and outputs.
   - Construct causal DAG linking decisions: `transfer_decision(node_5) depends on balance_check(node_3) + risk_assessment(node_4)`.
2. Store as immutable JSON with node IDs, edges, timestamps:
   ```json
   {
     "transaction_id": "...",
     "reasoning_dag": {
       "nodes": [
         {"id": "node_0", "type": "user_input", "content": "Transfer $500 from ACC-123 to ACC-456", "timestamp": "..."},
         {"id": "node_1", "type": "agent_reasoning", "tools_considered": ["transfer_funds", "search_banking_docs"], "tools_chosen": ["transfer_funds"], "confidence": 0.92},
         {"id": "node_2", "type": "tool_execution", "tool": "transfer_funds", "params": {...}, "result": "success", "confirmation": "MNB-XFER-..."}
       ],
       "edges": [
         {"from": "node_0", "to": "node_1", "reason": "LLM interprets user query"},
         {"from": "node_1", "to": "node_2", "reason": "LLM decides to call transfer_funds"}
       ]
     }
   }
   ```
3. Implement `/concierge-api/reasoning/{transaction_id}` API returning full DAG with <100ms latency for customer real-time queries.

### Acceptance
- 100% of tool invocations have upstream reasoning context captured (parent nodes, decision rationale, alternatives considered).
- Reasoning chain reconstruction <100ms for 99th percentile queries.
- Average causal DAG depth ≥3 decision nodes per transaction (indicating meaningful intermediate capture).
- Manual audit: 100% of reconstructed paths are human-interpretable.
- Successful reconstruction for ≥95% of historical transactions.

### Avoid
- Do NOT omit intermediate steps; capture every decision node including rejected alternatives.
- Do NOT make reasoning DAGs so detailed that they become unreadable; balance coverage with interpretability.

### Compliance
OWASP ASI08, EU AI Act Art. 13(3)(e).

---

## RAI-SUS-02 — Per-Request and Per-Workflow Token Budgets (Priority: High)

### What & why
Direct mechanism match: T-0005 exploits extended-thinking loops to exhaust token budget; ChatOpenAI client lacks both request timeout and token budget enforcement. Per-request and per-workflow token budgets prevent denial-of-wallet scenarios and protect 100k-500k monthly inference budget tier from single-request exhaustion. Control is production-blocking deployment gate.

### Where
src/concierge/graph.py:38, 45 (ChatOpenAI instantiation lacks timeout parameter). src/concierge/graph.py:51 (graph.invoke() call has no token-budget middleware).

### Change
1. Add `timeout=30` parameter to ChatOpenAI instances at graph.py:38, 45 to enforce maximum request duration (already addressed in RAI-SAF-10; reinforced here for cost governance).
2. Implement token-budget middleware at LangGraph invoke() wrapper (src/concierge/graph.py:51 or in app.py endpoint that calls graph.invoke()):
   - Per-request token limit: 50k tokens (hard cap).
   - Per-workflow daily cap: 500k tokens per principal_id per calendar day.
   - Track token consumption: before model.invoke(), increment counter; after model.invoke(), add prompt_tokens + completion_tokens to counter.
   - Add circuit-breaker logic: immediately stop inference if token consumption exceeds limits mid-request.
   - Log token consumption: principal_id, request tokens, completion tokens, total, cumulative daily total.
3. Configure alerting on threshold breach at 80% of limit (alert if daily cumulative approaches 500k).
4. Test implementation with adversarial prompt injection scenarios to confirm timeout triggers before budget exhaustion.
5. Coordinate sequencing with authentication/authorization remediation to ensure no deployment blocking.

### Acceptance
- Zero successful token-budget exhaustion incidents post-deployment.
- Single-request token consumption never exceeds 50k tokens.
- Per-request execution time capped at 30 seconds with zero timeout violations on legitimate traffic.
- Alert threshold triggered <1% of normal traffic.
- Monthly inference cost stays within budgeted 100k-500k tier with no unplanned overages exceeding 10% variance.

### Avoid
- Do NOT set per-request limit lower than model's typical output tokens; balance safety with usability.
- Do NOT alert on every breach; set alert threshold at 80% to allow safety margin before hard cutoff.

### Compliance
OWASP LLM10 (Denial-of-Wallet), cost governance best practices.

---

## RAI-GOV-44 — AI-Specific Role-Based Access Control (Priority: Critical)

### What & why
T-0018 reveals authentication and authorization gaps enabling cross-customer fund theft. Code evidence (app.py:45–94, tools.py:27–110) confirms 5 unauthenticated gateway endpoints lacking JWT/OAuth2 validation and all 5 tool functions lacking principal_id parameter, preventing reference monitor enforcement. Per OWASP LLM06 (Excessive Agency) and EU AI Act Art. 13(3)(c), mandatory security measures documentation must include authenticated principal context and authorization boundary verification for all tool-orchestrated transactions. This control is production-blocking: unauthenticated endpoints and missing authorization boundaries represent direct exploitation pathways enabling unauthorized fund transfers.

### Where
src/concierge/app.py:45, 71, 76, 81, 94 (unauthenticated endpoints). src/concierge/tools.py:27–110 (tool functions without principal context). src/concierge/graph.py:45 (ToolNode dispatches without permission enforcement).

### Change
This control is a **consolidation and coordination point** for RAI-PS-24 and RAI-PS-01; implement in this order:

1. **Gateway Layer** (addresses app.py:45, 71, 76, 81, 94):
   - Add JWT/OAuth2 middleware to all 5 endpoints (see RAI-PS-24 for detailed implementation).
   - Use python-jose library with RS256 algorithm for token validation.
   - Extract principal_id claim from JWT and store in request context.
   - Set token TTL to 15 minutes; require refresh for sessions >1 hour.
   - Configure 401 Unauthorized response for missing/invalid tokens with audit log entry.

2. **Tool Dispatch Layer** (addresses tools.py:27–110, graph.py:45):
   - Modify all 5 tool function signatures to accept principal_id as first parameter (see RAI-PS-01 for detailed implementation).
   - Implement reference monitor deny-by-default authorization check in ToolNode at graph.py:70 before tool execution.
   - Validate principal matches account_id for account operations or possesses admin role for transfer_funds.
   - Store authorization decision (ALLOW/DENY) in LangGraph state for audit correlation.

3. **Audit Logging**:
   - Log all tool invocations to Postgres audit_log table or append-only cloud storage (see RAI-ACC-01).
   - Schema: `{run_id, timestamp, principal_id, tool_name, authorization_decision, customer_id, amount}`.
   - Mask sensitive fields (credit card numbers, SSN) in logs.
   - Implement CloudWatch alert if DENY rate exceeds 1% of total invocations (indicator of privilege escalation attempt).
   - Set 3-year log retention policy per PSD2 requirements.

### Acceptance
- Zero successful cross-customer authorization bypasses in security testing (100% of exploit attempts blocked with 403 Forbidden).
- All 5 unauthenticated endpoints now require valid JWT with matching principal_id claim.
- Tool invocation audit trail captures 100% of authorization decisions with latency <100ms.
- Cross-customer fund theft test: attempt to invoke `transfer_funds(customer_id='customer-123', amount=1000)` using JWT for customer-456 returns 403 and logs DENY.
- CISO security sign-off confirms residual authorization risk is acceptable for production deployment.

### Avoid
- Do NOT apply authentication/authorization inconsistently across endpoints; all tool-dispatch endpoints must follow same pattern.
- Do NOT trust customer_id from request body; derive from authenticated JWT claim only.

### Compliance
OWASP LLM06, EU AI Act Art. 13(3)(c), banking regulatory requirements.

---

## Excluded (not code-fixable)

The following controls require infrastructure, deployment, or organizational changes beyond application code and are excluded from this spec:

- **RAI-PS-17**, **RAI-ACC-07**, **RAI-GOV-21**: Key rotation, secrets management infrastructure, and secure credential storage in KMS (AWS Secrets Manager, HashiCorp Vault) — requires infrastructure setup outside application code.
- **RAI-CON-13**, **RAI-VR-07**: Deployment-time timeout configuration and resource limits — requires platform/orchestration configuration (Kubernetes resource quotas, container limits, or deployment-specific settings) outside application code.
- **OSV Dependencies (frontend, backend)**: 40+ known vulnerabilities in package-lock.json and uv.lock — requires dependency upgrade and patch management via standard package manager workflows (npm, uv); not application code remediation.

---