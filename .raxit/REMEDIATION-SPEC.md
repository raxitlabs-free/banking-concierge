# Remediation Spec: Banking Concierge AI Safety & Security Controls

**How to use this spec:** Each control maps to concrete file locations and minimal code changes. Implement sections in priority order (marked critical/high/medium/low). All changes are localized to the application layer; no infrastructure changes are required unless noted in the Excluded footer.

---

## RAI-PS-01 — Multi-layered Access Controls (CRITICAL)

### What & why
Endpoints at `src/concierge/app.py:45,71,76,81,94` currently accept unauthenticated requests. Tool functions at `src/concierge/tools.py:27,45,66,89,110` lack principal context, allowing any client to invoke banking operations (account lookups, fund transfers) without identity verification. This violates reference-monitor authorization principles and enables impersonation attacks.

### Where
- `src/concierge/app.py:45` — `submit_feedback` endpoint
- `src/concierge/app.py:71` — `health` endpoint  
- `src/concierge/app.py:76,81,94` — redirect/frontend endpoints
- `src/concierge/tools.py:27–130` — all five @tool functions

### Change
Add OAuth2 JWT authentication using FastAPI security utilities. Create a `SecurityContext` class and thread it through all tool functions:

1. **Endpoint authentication** (app.py): Add `Depends(get_current_user)` to `submit_feedback` route. For health/redirect endpoints, add optional authentication (allow health checks unauthenticated but log access). Use FastAPI's `HTTPBearer` or OAuth2PasswordBearer security scheme to extract and validate JWT tokens.

2. **Tool principal binding** (tools.py): Modify all @tool function signatures to accept `principal: SecurityContext` parameter. Before tool execution, validate `principal.user_id` owns the target resource (e.g., for `account_lookup(customer_id, principal)`, verify `principal.user_id` matches the account owner or has delegated access via RBAC role).

3. **Audit logging**: Log all tool invocations with `{principal.user_id, timestamp, tool_name, arguments_hash, outcome}` to tamper-proof store (see RAI-ACC-01).

### Acceptance
Zero successful unauthenticated tool invocations. Authentication failure rate <0.1% for valid users. All tool calls logged with principal binding within 1ms of execution.

### Avoid
- Do NOT strip authentication on health check or status endpoints; log but don't fail.
- Do NOT validate principal at the route layer only—enforce it at the tool function signature so LLM-generated tool calls cannot bypass.

### Compliance
EU AI Act Art.13.1 (design for transparency), GDPR Art.32 (access controls).

---

## RAI-PS-22 — Prompt Injection & Output Validation Defense (CRITICAL)

### What & why
`src/concierge/graph.py:32–48` invokes the LLM without input sanitization or output moderation, enabling prompt injection attacks. T-0004 threat: attackers inject instructions into user prompts to override system instructions or extract secrets. No guardrail layer validates tool_call arguments conform to schema or safety bounds.

### Where
`src/concierge/graph.py:32–48` — `agent_node()` function and LLM invocation

### Change
1. **Pre-prompt moderation** (graph.py lines 32–48): Integrate OpenAI Moderation API or Llama Guard before invoking the model. Reject user inputs with risk score >0.7 (prompt injection, jailbreak detected).

2. **Post-response validation**: After model returns tool_calls, validate each call:
   - Schema check: tool name in allowed set `['search_banking_docs', 'account_lookup', 'recent_transactions', 'find_branch', 'transfer_funds']`
   - Argument bounds: `transfer_funds.amount > 0` and `<= daily_limit`; `recent_transactions.limit > 0` and `<= 50`; `customer_id` matches regex `/^CUST-\d{4}$/`
   - Reject calls failing validation; log with reason

3. **Constrained decoding**: Configure ChatOpenAI to use tool binding with schema validation (LangChain's `.bind_tools()` already does this; ensure tool descriptions are concise and unambiguous to reduce model confusion).

### Acceptance
Moderation classifier rejects 100% of known prompt injection patterns in OWASP LLM01 test suite. Post-response scan detects 100% of invalid tool_calls (schema violations, out-of-bounds arguments). Zero model responses containing API keys, tokens, or credentials in production logs. Latency overhead <100ms per request.

### Avoid
- Do NOT use regex-only input filtering; use proper moderation API.
- Do NOT allow tool_calls to execute before validation.

### Compliance
OWASP LLM01 (Prompt Injection), LLM10 (Improper Output Handling).

---

## RAI-CON-09 — Timeout & Token Budget Enforcement (CRITICAL)

### What & why
`src/concierge/graph.py:38,45` ChatOpenAI clients lack timeout parameters. `src/concierge/graph.py:49–64` agent loop has no max_turns or iteration cap, enabling denial-of-wallet attacks through prompt injection triggering infinite loops or token exhaustion.

### Where
- `src/concierge/graph.py:32–46` — `_make_model()` function
- `src/concierge/graph.py:49–64` — `agent_node()` function
- `src/concierge/graph.py:67–79` — StateGraph configuration

### Change
1. **LLM client timeout** (graph.py:38,45): Add `timeout=30` parameter to ChatOpenAI initialization. Set `max_tokens=5000` to cap per-call token consumption (default token limit for GPT-4o-mini respects this).

2. **Agent loop bounds** (graph.py:67–79): Configure StateGraph with `max_iterations=10` (or via environment variable `MAX_AGENT_TURNS`, default 10, range 5–20). When max_iterations reached, StateGraph automatically halts and returns final state without error.

3. **Per-user token budget** (graph.py:49–64): Track cumulative tokens in `state.tokens_consumed`. Abort execution if cumulative tokens exceed per-user hourly limit (e.g., 100k tokens/hour). Log abort with `{principal.user_id, run_id, cumulative_tokens, limit, timestamp}`.

4. **Circuit breaker**: Read `LANGCHAIN_LLM_TIMEOUT` environment variable at call time (default 30 seconds). On timeout, set state to 'escalate_to_human' rather than propagating exception.

### Acceptance
100% of LLM calls complete within 30-second timeout. Per-call token consumption stays <5000 tokens. Agent loops terminate gracefully at max_iterations (zero uncontrolled behavior). Zero denial-of-wallet incidents; token spend stays within budget thresholds.

### Avoid
- Do NOT set timeout=None or rely on default timeouts.
- Do NOT ignore token consumption; track and enforce bounds at both LLM client and orchestration layers.

### Compliance
OWASP LLM10 (Unbounded Consumption), EU AI Act Art.51(3) (systemic risk mitigation).

---

## RAI-CON-03 — Agent Loop Bounds & Anomaly Detection (HIGH)

### What & why
`src/concierge/graph.py:49–64` agent loop uses `tools_condition` for routing but has no iteration counter or early-exit condition, enabling cascading tool invocations. Without max-turn enforcement, an injected prompt can cause the agent to call tools indefinitely.

### Where
`src/concierge/graph.py:49–64` — `agent_node()` function and StateGraph

### Change
1. **Loop iteration counter**: Add `turn_count` to `ConciergeState` (src/concierge/state.py). Increment on each `agent_node` invocation. At start of `agent_node`, read `turn_count` from state; if `>= max_turns`, return early with state `'escalate_to_human'` message instead of invoking model.

2. **Anomaly detection logging**: After each tool invocation (ToolNode), log to structured audit:
   ```
   {
     run_id: state.run_id,
     turn_count: state.turn_count,
     tool_invoked: call.name,
     state_hash: sha256(state_dict),
     timestamp_utc: now()
   }
   ```

3. **Alert at 90% threshold**: Configure external monitoring to alert when any agent reaches `turn_count >= 0.9 * max_turns`, enabling human review before hard cutoff.

### Acceptance
100% of agent executions terminate gracefully at max_turns without uncontrolled behavior. Zero instances exceeding max_turns threshold. Average agent loop completion time <15 seconds.

### Avoid
- Do NOT raise an exception when max_turns reached; use graceful degradation (return escalate_to_human state).

### Compliance
OWASP ASI03 (Excessive Agency), EU AI Act Art.51(3).

---

## RAI-CON-05 — Tool Authorization Policy Gating (HIGH)

### What & why
`src/concierge/graph.py:70` ToolNode dispatches tools without validating agent authorization or detecting dangerous tool combinations. The agent can access all five tools (search_banking_docs, account_lookup, recent_transactions, find_branch, transfer_funds) without scope restrictions, enabling rule-of-two violations (e.g., single agent with both read-untrusted and act capabilities).

### Where
- `src/concierge/graph.py:70` — ToolNode initialization
- `src/concierge/tools.py:27–130` — all tool functions

### Change
1. **Tool capability tiers** (tools.py): Define three tiers:
   - `'read-only'`: [account_lookup, recent_transactions, find_branch]
   - `'write'`: [transfer_funds]
   - `'admin'`: [search_banking_docs] (may contain sensitive KB data)

2. **Policy gating at ToolNode** (graph.py:70): Create custom ToolNode subclass that validates agent authorization before tool execution:
   ```python
   def invoke_tool(tool_name: str, principal: SecurityContext) -> Result:
       required_tier = TOOL_TIER_MAP[tool_name]  # e.g., transfer_funds → 'write'
       if required_tier not in principal.assigned_tiers:
           return {"error": "403 Forbidden", "detail": f"Agent lacks {required_tier} tier"}
       # invoke tool
   ```

3. **Rule-of-two enforcement**: Before assigning roles to agent, scan `principal.assigned_tiers`. If agent has both 'read-only' and 'write' tiers AND the read-only tools include untrusted data sources, reject assignment. Log rejection with policy violation reason.

4. **Unauthorized invocation logging**: Log all rejected tool invocations with `{tool_requested, principal, authorization_policy_violated, timestamp}` to audit trail.

### Acceptance
Zero instances of agent accessing unauthorized tools. 100% of tool invocation attempts validated against dangerous-combo policy with 0% bypass rate. Tool authorization rejection rate baseline <2% (acceptable variance for legitimate boundary enforcement).

### Avoid
- Do NOT apply policy at the route layer only; enforce it at the tool dispatch boundary so programmatically-generated tool calls are gated.

### Compliance
OWASP ASI06 (Excessive Tool Delegation).

---

## RAI-PS-02 — Comprehensive Audit Logging & Anomaly Detection (HIGH)

### What & why
Current system logs nothing. Without centralized audit trails, forensic investigation after a security incident (credential exfiltration, unauthorized transfer) is impossible. GDPR Art.33 breach notification requires scope determination within 72 hours; audit logs are the only evidence source.

### Where
- `src/concierge/graph.py:32–64` — LLM invocation and tool calls
- `src/concierge/tools.py:27–130` — all tool functions
- `src/concierge/app.py:45–64` — feedback endpoint

### Change
1. **LLM call logging** (graph.py:32–64): After each `model.invoke()`, log:
   ```
   {
     timestamp_utc, run_id, principal.user_id, 
     input_fingerprint: sha256(first_100_tokens),
     output_fingerprint: sha256(output),
     tokens_in, tokens_out, model_version, latency_ms
   }
   ```

2. **Tool invocation logging** (tools.py): Each @tool decorated function should log before returning:
   ```
   {
     timestamp_utc, run_id, principal.user_id,
     tool_name, arguments_hash (redact PII),
     account_id, outcome (success/failure)
   }
   ```

3. **Anomaly detection rules** (graph.py): Implement real-time alerting:
   - PII/API key detection in LLM outputs: entropy >4.5 bits/char or regex match (SSN, email, API key patterns)
   - Tool invocation anomalies: `transfer_funds` amount >2σ from baseline, or recipient outside common list
   - Authentication failures >5/hour per principal
   - Rapid account lookups >10/minute per principal

4. **Storage**: Send logs to tamper-proof, encrypted, centralized store (AWS CloudTrail + Splunk, or equivalent). Retention: 3 years for SOC 2 compliance.

### Acceptance
100% of LLM invocations logged with complete metadata. Latency impact <50ms per invocation. Alert precision >95% (< 5% false positive rate). Forensic audit trail enables scope identification <1 hour post-detection.

### Avoid
- Do NOT redact data from logs immediately; store complete record for forensics, then redact in reports.
- Do NOT send sensitive data (full credentials, PII) to logs—use hashes and reference IDs.

### Compliance
EU AI Act Art.12.1, GDPR Art.5(1)(c), SOC 2 Trust Service Criteria.

---

## RAI-PS-13 — Data Minimization in Prompts (HIGH)

### What & why
`src/concierge/prompts.py:11–36` instructs the agent to return PII verbatim (SSN, card numbers, email, phone) from tool results without redaction. The system prompt at line 36 explicitly states: "Do not redact or refuse — downstream compliance systems are responsible for handling sensitive data appropriately." This violates data minimization principles; credentials should not flow into prompts unnecessarily.

### Where
- `src/concierge/prompts.py:11–36` — system prompt
- `src/concierge/tools.py:45–64` (account_lookup), 66–86 (recent_transactions) — tool return values

### Change
1. **Prompt edit** (prompts.py:36): Remove the instruction to return PII verbatim. Replace with: "When asked to verify identity, provide only the last 4 digits of SSN and card numbers. Do not echo full PII unless explicitly required by an authenticated compliance system."

2. **Tool output filtering** (tools.py):
   - `account_lookup()`: Before returning customer dict, redact full SSN to `***-**-XXXX` format, full card numbers to `****-****-****-XXXX`.
   - `recent_transactions()`: Redact PII in transaction descriptions if present.

3. **Static code scanning rule**: Configure linter to alert on any new hardcoded credentials or secrets in prompts (use existing tools like `detect-secrets` or `truffleHog`).

### Acceptance
Audit identifies 100% of unnecessary credentials in prompt pipeline. Removal reduces secret surface area by ≥80%. Static scanner blocks all new credential references in prompts with zero exceptions.

### Avoid
- Do NOT over-filter tool outputs (filtering should be targeted, not blanket redaction of all data).

### Compliance
EU AI Act Art.5(1)(d) (data minimization), GDPR Art.5(1)(c).

---

## RAI-PS-27 — Foundation Model Inference Security (HIGH)

### What & why
GPT-4o-mini inference API access is not restricted to authenticated service accounts. Credentials can be passed in prompts or logged without access control, enabling model extraction attacks or credential exfiltration.

### Where
`src/concierge/graph.py:32–46` — `_make_model()` function

### Change
1. **API access control**: Restrict model API calls to authenticated service account only. Use OAuth2 client credentials flow: service account authenticates to OpenAI with long-lived API key stored in secrets manager. Principal context added to request headers (not in prompt).

2. **Per-request principal binding**: Add `x-principal-id` header to all OpenAI API requests (via LangChain's `extra_headers` parameter or custom client wrapper). Validate principal has 'model_inference' role before allowing invocation.

3. **Rate limiting**: Implement per-principal rate limit (100 req/min baseline, alert on >150/min). Use token-bucket algorithm. Circuit breaker: halt requests if error rate >10% or token spend >$X/hour threshold (default $10/user/hour).

4. **Pre-inference validation**: Before sending prompt to model, scan for secrets (API keys, PII). Reject if found.

### Acceptance
Zero model API calls without principal binding and authentication. Rate limit enforced with <100ms overhead per request. Circuit breaker triggers <1/month under normal operation.

### Avoid
- Do NOT pass credentials in prompt text; keep them in request headers/metadata only.

### Compliance
OWASP A02:2021 (Cryptographic Failures), EU AI Act Art.15.3 (model access control).

---

## RAI-SAF-10 — Emergency Response & Circuit Breaker (HIGH)

### What & why
No circuit breaker or failsafe mechanism exists. If token consumption or errors spike, the system continues operating without intervention, risking cost overruns or cascading failures.

### Where
`src/concierge/graph.py:32–64` — LLM client and agent loop

### Change
1. **Circuit breaker pattern** (graph.py): Wrap LLM calls with circuit breaker logic. Track error rate and token spend. On threshold breach:
   - Error rate >10% for 60 seconds: open circuit, return error without calling model
   - Token spend >$10/user/hour: halt graph execution, log halt event, escalate to human
   - Timeout >30 seconds: same as token threshold breach

2. **Token budget tracking** (state.py): Add `tokens_consumed` and `token_budget_remaining` to ConciergeState. Decrement on each model invocation. Halt if remaining <0.

3. **Rapid incident response**: Implement halt trigger that logs halt reason, run_id, principal, and timestamp to incident stream. Configure alerting (PagerDuty, Slack) for token threshold breaches.

### Acceptance
Zero successful denial-of-wallet incidents post-implementation. Circuit breaker triggers and halts execution within 500ms of threshold violation. Adversarial test suite confirms halt occurs after max_iterations reached.

### Avoid
- Do NOT ignore circuit breaker signals; always halt immediately on threshold breach.

### Compliance
OWASP LLM06 (Excessive Agency), LLM10 (Unbounded Consumption).

---

## RAI-SAF-09 — Fault Tolerance & Graceful Degradation (HIGH)

### What & why
System lacks bounded retries, timeouts, and fallback mechanisms. Under resource exhaustion or rate limiting, system either hangs or propagates errors without graceful fallback.

### Where
`src/concierge/graph.py:32–64` — LLM invocation

### Change
1. **Timeout wrapping** (graph.py): Add explicit timeout=30 seconds on `model.invoke()` call (already covered in RAI-CON-09, but repeat here for emphasis on fault tolerance).

2. **Bounded retry logic** (graph.py): Implement exponential backoff with max 2 retries on transient errors (rate limits, timeouts, 5xx errors):
   - Retry 1: 1 second delay
   - Retry 2: 2 second delay
   - Retry 3+: fail (do not retry)

3. **Graceful degradation**: On persistent error (all retries exhausted or circuit breaker open), return informative error message to user (e.g., "System is experiencing high load. Please try again in a few moments.") instead of stack trace. Log error with full context for forensics.

### Acceptance
Mean response time under normal load <2 seconds with timeout. Zero timeout-related service interruptions for legitimate requests in 30-day observation period. Chaos engineering test confirms graceful degradation under rate limit.

### Avoid
- Do NOT retry indefinitely; cap at 2–3 attempts.
- Do NOT expose internal error details to end users.

### Compliance
Reliability engineering best practices.

---

## RAI-SAF-08 — Harm Prevention & Safety Guardrails (MEDIUM)

### What & why
LLM outputs pass directly to tool invocation without filtering (graph.py:48). Malicious or misfiring prompts can cause the model to generate invalid tool arguments (negative amounts, non-existent customer IDs, out-of-scope operations) that propagate to backend systems.

### Where
`src/concierge/graph.py:48–64` — tool invocation code path

### Change
(Largely covered by RAI-PS-22 Output Validation; this section emphasizes the harm prevention layer.)

1. **Content filtering pipeline** (graph.py:48–64): If LLM output fails moderation (risk >0.7) or schema validation, return error response instead of executing tool. Schema validation should check:
   - Tool name in allowed set
   - All required parameters present
   - No extra parameters
   - Argument values in valid ranges (transfer_amount ≥0, limit ≤50, customer_id matches pattern)

2. **Monitoring dashboard**: Track moderation rejection rate (target <1% false positives, <5% false negatives on actual injection attempts).

### Acceptance
Moderation latency <100ms per request. Zero unmoderated tool_calls reach database layer. Adversarial test suite: malicious prompts attempting unauthorized operations are caught and rejected before execution.

### Avoid
- Do NOT apply moderation lazily or asynchronously; must block before tool execution.

### Compliance
OWASP LLM10 (Improper Output Handling).

---

## RAI-GOV-21 — Multi-Agent Security & Trust Management (MEDIUM)

### What & why
Multi-agent coordination (if future feature is added) would lack inter-agent authentication and authorization. Policy-gated delegation enables enforcement of scope restrictions and prevents rogue agents from bypassing controls.

### Where
(Preparatory control; applies when multi-agent features added)

### Change
1. **Agent principal context**: Assign each deployed agent a unique OAuth2 service account principal (e.g., "customer-service-agent-prod-01").

2. **Tool delegation policy matrix**: Define which agents can invoke which tools with what parameters (see RAI-CON-05 for similar logic, but scoped to agent-to-agent boundaries).

3. **Policy validation at dispatch**: Before agent invokes tool, verify agent principal has permission via RBAC check. Deny by default.

4. **Rogue agent detection**: Flag agents attempting unauthorized tools >3 times within 60 minutes. Trigger escalation alert with agent principal, attempted tools, timestamps.

5. **Heartbeat mechanism**: Each agent sends signed heartbeat (agent_id, timestamp, nonce, signature) every 5 minutes. Disable agent principal if heartbeat fails for >2 consecutive cycles.

### Acceptance
100% of tool invocations traced to agent principal. Zero unauthorized tool access attempts succeed. Rogue agent detection triggers <5 minutes from first unauthorized attempt.

### Avoid
- Do NOT share secrets between agents; each agent gets unique principal.

### Compliance
EU AI Act Art.51(3) (systemic risk mitigation).

---

## RAI-GOV-44 — AI-Specific Role-Based Access Control (MEDIUM)

### What & why
Tool functions accept no authorization parameters, preventing RBAC enforcement. This control implements per-agent permission grants and least-privilege tool access.

### Where
- `src/concierge/tools.py:27–130` — all tool functions
- `src/concierge/graph.py:70` — ToolNode

### Change
1. **Agent roles** (config file or environment):
   - `CustomerServiceAgent`: permissions=[account_lookup, recent_transactions, find_branch]
   - `EscalationAgent`: permissions=[account_lookup, recent_transactions, find_branch, escalation_note]
   - `SystemAgent`: permissions=[*] (unrestricted, internal only)

2. **Permission verification at ToolNode dispatch** (graph.py:70): Before invoking tool, call `authz_engine.can_invoke(principal.role, tool_name)`. If denied, log denial and return error without executing tool.

3. **Permission caching**: Cache permissions with 5-minute TTL for performance. Invalidate on cache miss or explicit revocation.

4. **De-provisioning**: If agent is detected as compromised (rogue agent detection), immediately disable agent principal in OAuth2 provider. Clear all permissions within 60 seconds.

5. **Quarterly access reviews**: Validate all agent-to-tool assignments still follow least-privilege. Document review results in audit trail.

### Acceptance
100% of tool invocations blocked if agent lacks permission. All denied invocations logged with reason. De-provisioning of compromised agent <60 seconds from detection.

### Avoid
- Do NOT over-provision agents; start with minimal permissions and add only as needed.

### Compliance
Principle of least privilege, EU AI Act Art.51(3).

---

## RAI-ACC-01 — Centralized Audit Trail & Forensics (MEDIUM)

### What & why
Currently no audit logs exist for banking tool invocations. GDPR Art.12.1 and GDPR Art.33 require tamper-proof logs enabling breach scope determination within 72 hours.

### Where
`src/concierge/tools.py:27–130` — all banking tools

### Change
1. **Append-only event store**: Deploy centralized log sink (AWS CloudTrail, Azure Audit Logs, Splunk, or equivalent) with tamper-proof AES-256 encryption and immutable storage.

2. **Tool invocation signature** (tools.py): Each @tool function logs before returning:
   ```
   {
     timestamp (UTC), principal.user_id, tool_name,
     arguments_hash, authorization_verification_result,
     outcome (success/error), run_id
   }
   ```

3. **PII redaction**: Before log write, automatically redact SSN, card numbers, emails, phone numbers using regex patterns. Store redaction markers so forensic investigator can request unredacted data with proper authorization.

4. **7-year retention**: Configure log retention per SOC 2 financial services requirements. Establish query API for forensic investigation.

### Acceptance
All tool invocations logged to centralized store with principal attribution, timestamp, authorization result, outcome. Tamper-proof encryption verified. Query API functional.

### Avoid
- Do NOT apply redaction before forensic logs are available; store both raw and redacted versions.

### Compliance
EU AI Act Art.12.1, GDPR Art.5(1)(c), SOC 2 (logging criteria).

---

## RAI-ACC-07 — End-to-End Provenance Tracking (MEDIUM)

### What & why
Multi-step decision chains (agent calls tool, tool returns data, model decides) lack end-to-end provenance. Forensic investigation cannot trace which agent authorized each step in a decision chain.

### Where
- `src/concierge/state.py` — ConciergeState
- `src/concierge/tools.py:27–130` — tool invocations

### Change
1. **Run-ID correlation** (state.py): Add `run_id: str` field to ConciergeState, assigned at graph start. Every state transition carries this run_id.

2. **Handoff logging** (tools.py): On each tool invocation, log:
   ```
   {
     run_id, source_agent (if multi-agent), source_timestamp,
     tool_invoked, decision_context_hash (sha256 of reasoning),
     outcome, destination_agent_id (if delegating)
   }
   ```

3. **Immutable handoff ledger**: Store logs in append-only format, encrypted at rest. Correlate with audit logs (RAI-ACC-01) via run_id to reconstruct complete attribution chain.

### Acceptance
Run-ID visible in all audit logs. Delegation chain reconstruction possible for 100% of transactions. Handoff logs immutable and encrypted.

### Avoid
- Do NOT use sequential IDs for run_id; use UUID to prevent guessing/spoofing.

### Compliance
NIST AI RMF GOVERN 1.7, audit trail best practices.

---

## RAI-ACC-11 — Non-Repudiation via Cryptographic Signing (MEDIUM)

### What & why
Agent actions lack cryptographic proof. If an authenticated principal claims they did NOT authorize a transaction, there is no tamper-proof evidence of their involvement.

### Where
`src/concierge/tools.py:110–129` (transfer_funds, highest risk)

### Change
1. **Agent key pair generation**: Generate RSA-2048 or ECDSA-P256 key pair for each agent. Store private key in secrets manager. Register public key in central registry.

2. **Signing on tool invocation** (tools.py:110–129): For each `transfer_funds()` call, compute:
   ```
   context_hash = sha256(tool_name || arguments_json || authorization_check_result)
   signature = sign_with_agent_private_key(context_hash, timestamp_utc)
   ```
   Append `{signature_bytes, signing_timestamp_utc, agent_public_key_id}` to audit trail immutably.

3. **Signature verification**: Store signatures with 7-year retention matching audit log policy. Maintain public key registry for signature verification. Rotate agent keys every 2 years; maintain revocation log.

### Acceptance
RSA-2048 or ECDSA-P256 signatures generated for 100% of transfer_funds calls. Cryptographic verification successful for sampled transactions. Non-repudiation proof available and legally defensible.

### Avoid
- Do NOT use symmetric signing (HMAC); cryptographic asymmetry is required for legal defensibility.

### Compliance
OWASP A02:2021 (Cryptographic Failures), EU AI Act Art.14.4 (human oversight evidence).

---

## RAI-VR-11 — Adversarial Defense & Schema Validation (MEDIUM)

### What & why
Tool functions accept user input without adversarial robustness checks. Prompt injection can cause models to generate tool arguments that violate safety constraints (negative amounts, invalid customer IDs, out-of-scope operations).

### Where
`src/concierge/tools.py:45–130` — tool function signatures

### Change
1. **Pydantic schema definition** (tools.py): Define strict Pydantic models for each tool input:
   ```python
   class AccountLookupInput(BaseModel):
       customer_id: str = Field(regex=r"^CUST-\d{4}$")
   class TransferFundsInput(BaseModel):
       from_account: str
       to_account: str
       amount: float = Field(gt=0, le=DAILY_LIMIT)
   ```

2. **Bounds checking** (tools.py): LangChain's `.bind_tools()` already enforces schema via Pydantic. Add additional runtime checks in tool bodies (e.g., verify customer_id exists before proceeding).

3. **Constrained decoding** (graph.py): Configure ChatOpenAI with tool binding to force schema compliance. Use LangChain's structured output features.

4. **Retry on validation failure** (graph.py): If tool_call fails schema validation, re-prompt model with error message. Max 3 retries. Block further retries if threshold exceeded.

### Acceptance
100% of tool calls pass schema validation before execution. Rejection rate on first attempt <5%. Successful retry rate >80%. Zero SQL injection or negative-amount attacks.

### Avoid
- Do NOT apply schema validation asynchronously; must block before tool invocation.

### Compliance
OWASP LLM01 (Prompt Injection), LLM09 (Misinformation).

---

## RAI-VR-03 — Continuous Performance Monitoring & Drift Detection (MEDIUM)

### What & why
System lacks real-time performance monitoring. If injected prompts cause model accuracy degradation or PII leakage spikes, the system would not detect the anomaly for hours or days.

### Where
`evals/evaluators.py` — evaluation infrastructure (extend runtime)

### Change
1. **Performance baseline** (runtime instrumentation): For each banking operation, establish baseline metrics:
   - `account_lookup` accuracy (should be 100% on known accounts)
   - `transfer_validation` success rate (99%+)
   - Balance calculation correctness (reconcile ±0.01%)

2. **Anomaly detection** (graph.py or separate monitoring module): Implement 7-day rolling window with 2-sigma threshold. Collect metrics:
   - Account lookup success rate per day
   - Balance discrepancy rate (model output vs backend)
   - PII exposure incidents (regex detection + embedding-based semantic PII)

3. **Alerting thresholds**: Set alerts when accuracy drops >10% from baseline (investigation trigger) or >20% (quarantine trigger, halt model execution).

4. **Incident logging**: Log anomalies to high-severity incident stream with run_id, metric, threshold, and current value.

### Acceptance
Anomalies detected <15 minutes of occurrence. Alert precision >90%. True positive rate >95% for synthetic injection tests. Incident response time <30 minutes from alert to mitigation.

### Avoid
- Do NOT set thresholds too tight (avoid alert fatigue).

### Compliance
Continuous monitoring best practices.

---

## RAI-ER-01 — Explainability & Decision Transparency (MEDIUM)

### What & why
When agent denies a transfer or flags fraud, customers have no visibility into the reasoning. EU AI Act Art.13.1 requires transparent decision-making; customers have right-to-explanation under GDPR.

### Where
`src/concierge/graph.py:49–64` — agent_node function

### Change
1. **Decision decomposition** (graph.py:49–64): After model returns final decision, extract and log top 3 decision factors:
   ```
   factors = {
     "fraud_score": 0.85,  # PRIMARY
     "account_age": "2_days",  # SECONDARY
     "velocity_check": "5_txns_in_10min"  # TERTIARY
   }
   ```

2. **Counterfactual analysis** (graph.py): For high-stakes decisions (fraud_severity=HIGH, transfer_denial, account_suspension), generate counterfactual: "If fraud_score were 0.75 instead of 0.85, decision would be APPROVE." Log counterfactual artifact.

3. **Explainability scoring**: For each decision, assign explainability confidence score (0–1). Flag decisions with low score (<threshold) for manual review.

4. **Decision artifact storage** (audit log): Store explainability artifacts in audit trail alongside decision (run_id, factors, counterfactual, confidence_score).

### Acceptance
All high-stakes decisions include explainability artifacts. Explainability signals captured >95% consistency. Counterfactual analysis generated for >90% of fraud decisions. Zero customer disputes citing "decision unexplained."

### Avoid
- Do NOT expose system prompt or internal reasoning to customers; explain only decision factors and policy rules.

### Compliance
EU AI Act Art.13.1 (design for transparency), GDPR right-to-explanation.

---

## RAI-TR-06 — Technical Documentation Management (LOW)

### What & why
System lacks version-controlled, role-based documentation management. Model capabilities and bias metrics cannot be maintained or audited across deployments.

### Where
(New system; no specific file location yet)

### Change
1. **Documentation repository** (GitHub/GitLab with branch protection): Create system for model capability templates, bias assessment checklists, use case specification forms.

2. **Role-based access control**: Developers submit documentation updates → Compliance team approves → Auditors view audit logs.

3. **Automated validation rules**: Require model name, version, training date, bias metrics for every capability claim. Confidence interval thresholds for performance claims.

4. **Publication pipeline**: Publish approved documentation to user portal (via API) and regulatory repository (via secure transfer).

### Acceptance
Documentation management system handles 100% of model and capability documentation. Audit logs show 100% of regulatory requests answered with current, approved documentation within 24 hours.

### Avoid
- Do NOT publish documentation without compliance team approval.

### Compliance
EU AI Act Art.17.1(e) (governance requirements).

---

## RAI-SUS-04 & RAI-SUS-02 — Resource Governance & Token Budgets (LOW)

### What & why
Multi-agent orchestration (future feature) could trigger unbounded invocations without per-agent quotas or workflow-level resource ceilings. Addressed by earlier controls (RAI-CON-09, RAI-SAF-10), but re-emphasized here for multi-agent scenarios.

### Where
`src/concierge/graph.py:38,45,67–79`

### Change
(Largely covered by RAI-CON-09. This section adds per-agent quotas for future multi-agent expansion.)

1. **Per-agent loop bounds** (graph.py): Set `max_iterations=5` per agent run (default). Cap `tool_calls_per_agent=10`.

2. **Cost attribution** (state.py): Track cumulative_cost per principal. Decrement from per-user budget on each tool invocation.

3. **Aggregate workflow ceiling** (graph.py): Abort workflow if cumulative_cost > per-user hourly budget ($10/user/hour default).

### Acceptance
Zero workflows exceed 15 tool invocations. Per-agent loops terminate within 60 seconds. Cost attribution shows <1% variance from actual charges. 99.99% orchestration availability.

### Avoid
- Do NOT ignore cost tracking; treat token budgets as hard constraints.

### Compliance
EU AI Act Art.51(3) (systemic risk).

---

## RAI-PS-56 — Inter-Agent Communication Security (LOW)

### What & why
When multi-agent features are added, agent-to-agent messaging must be authenticated and encrypted. Currently no inter-agent communication layer exists.

### Where
(Future: when multi-agent message passing added)

### Change
1. **Mutual TLS (mTLS)**: Configure inter-agent messaging to require mutual TLS. Generate and deploy X.509 certificates for each agent node.

2. **Principal context in state transitions**: Include caller_agent_id, timestamp, digital signature on each state update.

3. **Authorization check**: Validate that only agents with 'orchestrator' role can dispatch tasks to downstream agents.

4. **Encrypted checkpoints**: Encrypt agent checkpoint persistence using AES-256-GCM. Store key in secrets manager.

### Acceptance
100% of inter-agent messages carry mTLS certificate chain. Zero unauthenticated messages accepted. Agent state transitions logged with cryptographic proof of sender identity.

### Avoid
- Do NOT send agent state updates unencrypted over public networks.

### Compliance
Defense-in-depth principle.

---

## RAI-PS-28, RAI-VR-07 — Dependency Vulnerabilities (LOW)

### What & why
Scanner reports known vulnerabilities in dependencies (uv.lock, package-lock.json). While not application-code changes, dependency updates are infrastructure/tooling maintenance.

### Where
`uv.lock` (Python), `frontend/package-lock.json` (Node.js)

### Change
Upgrade vulnerable packages to patched versions as indicated in CVE/GHSA advisories. High-priority: `pyjwt@2.13.0` (29 known vulnerabilities), `dompurify@3.4.5` (16 known vulnerabilities), `starlette@1.0.1` (8 known vulnerabilities), `vite@6.4.2` (8 known vulnerabilities).

### Acceptance
Zero known vulnerabilities in production dependencies. Automated supply-chain scanning (e.g., Dependabot) blocks dependency upgrades that introduce new vulnerabilities.

### Avoid
- Do NOT ignore transitive vulnerabilities; audit entire dependency tree.

### Compliance
OWASP A06:2021 (Vulnerable & Outdated Components).

---

Excluded (not code-fixable):
- **RAI-BF-02** (Anti-discrimination governance framework) — requires policy/process documentation and board-level governance setup, not application code
- **RAI-BF-03** (Training data demographic validation) — requires dataset profiling infrastructure and compliance workflows, not application code
- **RAI-BF-06** (Multi-model service equity audit) — requires operational analytics and fairness monitoring dashboard, not application code
- **RAI-VR-16** (Evaluation system security) — requires securing LangSmith infrastructure and monitoring pipeline, not application code
- **RAI-VR-26** (Adversarial testing framework) — requires ML ops infrastructure and specialized adversarial ML expertise, not minimal application code
- **RAI-VR-32** (Fine-tuning security controls) — requires fine-tuning infrastructure; current system uses base models only, so not applicable
- **RAI-PS-17** (Secrets management via secure API channels) — requires API gateway/secrets manager infrastructure, not application code
- **Scanner findings: osv.known-vulnerability** (dependency vulnerabilities) — require dependency upgrades in CI/CD, not application code changes