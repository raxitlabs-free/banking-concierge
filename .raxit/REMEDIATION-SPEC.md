# Remediation Spec: Banking Concierge AI Agent Security & Supply Chain Controls

**How to use:** Implement each section as written; execute full regression test suite post-changes; verify via automated scanning that all findings are resolved.

## RAI-CON-09 — LLM Call Timeout Enforcement (CRITICAL / P0)

### What & why
Unbounded LLM client calls create denial-of-wallet (DoW) vulnerability. Injected instructions can construct recursive loops triggering runaway token consumption and uncontrolled API costs. The scanner identifies missing explicit timeout configuration on LLM clients (ChatOpenAI instances) in graph.py:38,45, enabling indefinite LLM blocking and cost bleed.

### Where
- `src/concierge/graph.py:38–46` — ChatOpenAI client instantiation (via LangSmith LLM Gateway) lacks timeout parameter
- `src/concierge/graph.py:45` — ChatOpenAI fallback client (direct to OpenAI) also lacks timeout parameter
- `src/concierge/graph.py:49–64` — agent_node function lacks per-invocation timeout enforcement

### Change
1. **Add explicit timeout to both ChatOpenAI clients** in `_make_model()` (graph.py:38,45):
   - Set `timeout=30` (seconds) on both model instantiations: gateway-routed and fallback
   - Set `max_tokens=500` to cap per-invocation response size (limits accumulated token spend)
   
2. **Implement cost budget enforcement** in middleware or dependency injection:
   - Track cumulative daily token spend per principal (read from request context, e.g., X-User-ID header or JWT sub claim)
   - Reject new LLM calls if cumulative spend exceeds daily cap (e.g., $10/day for dev, $5/day for test)
   - Configure per-principal budget via environment variables: `LLM_DAILY_BUDGET_<PRINCIPAL>=10.00`
   
3. **Add circuit-breaker logic** to agent_node:
   - Check cumulative spend before calling model.invoke()
   - If 80% of budget consumed, log alert (alert infrastructure to send to security team)
   - If 100% consumed, raise RuntimeError("Daily LLM budget exhausted; LLM calls rejected until 00:00 UTC")
   - Implement simple in-memory tracking with TTL-based reset at midnight UTC (or use Redis for distributed systems)

### Acceptance
- Zero LLM calls exceed 30-second timeout in production traces (verify via LangSmith monitoring)
- Daily cost variance <5% from baseline (compare spend to expected utilization)
- Budget enforcement blocks 100% of over-limit invocations (test with synthetic high-spend prompt)
- Loop detection / circuit breaker triggers within first 3 turns of injection-triggered recursion (red-team test)

### Avoid
- Do NOT introduce module-level mutable state to track spend (each process/replica has independent view). Instead: (a) use distributed cache (Redis) for multi-instance deployments, or (b) accept per-process limits as acceptable for single-instance testing. For production, implement distributed budget enforcement.
- Do NOT fail silently; raise explicit RuntimeError when budget exhausted so LLM receives error and cannot retry indefinitely.
- Do NOT rely on LangSmith's cost estimates (may lag). Calculate tokens directly: `len(response.content.split()) * 1.3` (rough heuristic) or use token_counter libraries.

### Compliance
OWASP LLM06 (Excessive Agency), OWASP LLM10 (Unbounded Consumption)

---

## RAI-PS-01 — Multi-Layered Access Control & Authentication (CRITICAL / P0)

### What & why
Unauthenticated gateway endpoints expose financial tools to any caller, enabling unauthorized tool invocation and financial fraud. The scanner identifies 5 endpoints (app.py:45,71,76,81,94) and 5 tools (tools.py:27,45,66,89,110) lacking authentication dependencies and principal context parameters. Per OWASP A01:2021 (Broken Access Control) and LLM06 (Excessive Agency), this is the foundational control blocking unauthorized privilege escalation.

### Where
- `src/concierge/app.py:45` — POST /concierge-api/feedback endpoint lacks authentication
- `src/concierge/app.py:71` — GET /health endpoint lacks authentication (operational—exempt with justification)
- `src/concierge/app.py:76,81,94` — Redirect and fallback routes lack authentication (operational—exempt)
- `src/concierge/tools.py:27` — search_banking_docs tool has no principal_id parameter
- `src/concierge/tools.py:45` — account_lookup tool has no principal_id parameter
- `src/concierge/tools.py:66` — recent_transactions tool has no principal_id parameter
- `src/concierge/tools.py:89` — find_branch tool has no principal_id parameter (data public, but inconsistent)
- `src/concierge/tools.py:110` — transfer_funds tool has no principal_id parameter (most critical)

### Change
1. **Deploy JWT bearer-token authentication middleware** to FastAPI:
   - Create a dependency `get_authenticated_user()` that validates Authorization header (Bearer token)
   - Verify JWT signature against public key; reject if missing/invalid
   - Extract `sub` (subject / principal_id) claim from token; reject if absent
   - Apply dependency to `/concierge-api/feedback` endpoint (line 45)
   - Exempt `/health` and static file routes (`/concierge/*`) with explicit documentation (operational endpoints, no PII exposure)

2. **Inject principal_id into all tool function signatures**:
   - Add `principal_id: str` parameter to all 5 tools (search_banking_docs, account_lookup, recent_transactions, find_branch, transfer_funds)
   - For transfer_funds, add additional validation: principal_id must own both source and destination accounts
   - Thread principal_id through tool dispatch: LangGraph's ToolNode must bind principal_id from request context (e.g., via FastAPI request scope or thread-local context)

3. **Implement deny-by-default authorization checks inside each tool**:
   - search_banking_docs: no per-principal restriction (assume banking docs public within organization)
   - account_lookup: validate that principal_id matches customer_id OR principal has role="admin"; reject otherwise
   - recent_transactions: validate that principal_id matches customer_id OR principal has role="admin"
   - find_branch: no per-principal restriction (branch data public)
   - transfer_funds: validate that principal_id owns from_account AND is whitelisted for to_account (requires account ownership table or lookup)

4. **Implement token refresh logic**:
   - Set JWT expiry to 60 minutes (iat + 3600 seconds)
   - Implement sliding-window refresh: if token is within 7 days of expiry but >5 minutes old, issue new token with refreshed expiry
   - Rotate JWT signing keys every 90 days (operational task; document in runbooks)

### Acceptance
- Zero successful unauthenticated tool invocations (automated test: POST /concierge-api/feedback without Authorization header returns 401)
- All endpoints require valid JWT token with matching principal context (compliance audit confirms)
- Tool access logs show principal_id on 100% of calls (verify log format)
- Failed authentication rate remains <1% of legitimate traffic (monitor error 401s in production)
- token refresh works seamlessly (test with token near expiry, verify new token issued)

### Avoid
- Do NOT store principal_id in request.user or global state; thread it through function parameters or use FastAPI Depends with request scope
- Do NOT accept anonymous/unauthenticated requests as a fallback; fail fast with 401
- Do NOT use hardcoded JWT secrets; load from environment (call time, not import time) so key rotation takes effect without restart

### Compliance
OWASP A01:2021 (Broken Access Control), OWASP LLM06 (Excessive Agency), OWASP Agentic AI T3 (Privilege Compromise)

---

## RAI-PS-24 — Tool Authorization & API Security with Cedar Policy Engine (CRITICAL / P0)

### What & why
Fine-grained per-request authorization prevents unauthorized access to financial operations. The scanner identifies zero authorization gates across all five tools, enabling account enumeration and transaction history extraction. Control requires policy-engine-mediated authorization (Cedar, OPA, or AWS Verified Access Policy) with deny-by-default ruleset enforcing role + resource + action constraints.

### Where
- `src/concierge/app.py:45` — Feedback endpoint lacks authorization gate (low risk—no financial data)
- `src/concierge/tools.py:27,45,66,89,110` — All 5 tools lack authorization enforcement at dispatch boundary

### Change
1. **Integrate Cedar policy engine** (or OPA/AVP as alternative):
   - Add `cedar` or `cedar-policy` Python library to dependencies
   - Define Cedar schema: entities = {User(role: String), Account(owner_id: String, type: "savings" | "checking"), Tool(name: String, risk_level: "low" | "high")}
   - Define authorization rules (pseudo-Cedar policy language):
     ```
     permit (principal: User, action: Action, resource: Tool) 
     when { 
       action == "invoke" && resource.name == "account_lookup" 
       && principal.role in ["admin", "support_tier_2"];
     };
     
     permit (principal: User, action: Action, resource: Tool) 
     when { 
       action == "invoke" && resource.name == "transfer_funds" 
       && principal.role == "admin" && context.transfer_limit <= 5000;
     };
     ```
   - Load policy from YAML/JSON file (read at startup, reload on config change)

2. **Implement policy gate in middleware or decorator**:
   - Create a FastAPI dependency or decorator `@require_authorization(tool_name, action)` that:
     - Extracts principal_id and role from JWT token (from previous RAI-PS-01)
     - Calls `cedar.authorize(principal, action, resource)` before tool invocation
     - Logs authorization decision (principal, tool, action, decision, timestamp, reason if denied)
     - Raises HTTPException(403, detail="Access denied by policy") if decision == DENY
   - Apply decorator to all tool invocations in LangGraph ToolNode

3. **Configure per-tool access policy**:
   - transfer_funds: restricted to admin role, max 5 transfers/hour, daily limit $5k per principal
   - account_lookup: restricted to principal's own accounts + admin override
   - recent_transactions: restricted to principal's own accounts + admin override
   - search_banking_docs: unrestricted (public docs)
   - find_branch: unrestricted (public data)

4. **Log all authorization decisions**:
   - Structured logging: `{timestamp: ISO8601, principal_id, tool_name, action, decision: "ALLOW"|"DENY", reason, context}`
   - Send to centralized audit sink (CloudWatch Logs, ELK, Splunk) with tamper-proof storage

### Acceptance
- All tool invocations logged with authorization decision (verify log format in production)
- Zero unauthorized tool executions succeed (test: attempt to invoke transfer_funds as non-admin, verify 403 and log entry)
- Policy engine rejects 100% of deny-by-default requests (compliance test: policy evaluation accuracy >99.9%)
- Audit log shows authorization decision on 100% of tool calls (audit completeness check)
- Zero account enumeration via unauthenticated tool access (red-team test with account_lookup)

### Avoid
- Do NOT implement custom ad-hoc authorization logic; use a policy engine so rules are auditable, versioned, and testable
- Do NOT log authorization denials without also logging the principal context (needed for incident investigation)
- Do NOT allow principal to bypass policy via LLM instruction injection; authorization check must be enforced at dispatch boundary, not in LLM prompt

### Compliance
OWASP LLM06 (Excessive Agency), Agentic AI T3 (Privilege Compromise), EU AI Act Article 12.1 (Automatic event recording)

---

## RAI-PS-02 — Comprehensive Audit Logging & Real-Time Monitoring (HIGH / P1)

### What & why
Audit trails enable forensic investigation of fraud and unauthorized access post-incident. The scanner identifies absent audit logging for tool invocations, preventing root-cause analysis. Control requires structured logging of all tool calls (timestamp, principal, action, parameters, outcome) with real-time alerting on threshold breaches (rate anomalies, geographic anomalies, cost thresholds).

### Where
- `src/concierge/app.py:1` — No observability infrastructure for tool invocation logging
- `src/concierge/graph.py:49–64` — agent_node lacks invocation tracking
- `src/concierge/tools.py:27–130` — Tool implementations lack audit hooks

### Change
1. **Configure structured logging for all tool invocations**:
   - Create a middleware or decorator that logs at dispatch time (before tool invocation):
     ```python
     {
       "timestamp": "2026-12-20T14:35:42Z",
       "principal_id": "user-123",
       "tool_name": "transfer_funds",
       "action": "invoke",
       "parameters": {"from_account": "1234", "to_account": "5678", "amount": 100},  # sanitized (redact credentials)
       "request_id": "run-uuid",
       "ip_address": "192.0.2.1",
       "user_agent": "Mozilla/5.0..."
     }
     ```
   - Log response/outcome immediately after tool execution:
     ```python
     {
       "timestamp": "2026-12-20T14:35:43Z",
       "request_id": "run-uuid",
       "tool_name": "transfer_funds",
       "outcome": "success" | "error",
       "error_message": "if error",
       "execution_duration_ms": 1234,
       "output_hash": "sha256(output)"  # for idempotency verification
     }
     ```

2. **Configure centralized log sink** (CloudWatch Logs, ELK, Splunk):
   - Set retention policy: 7 years minimum per FCA/banking regulations
   - Enable S3 backup with immutable object lock (prevents log deletion)
   - Implement tamper-evident logging: cryptographic HMAC-SHA256 of each log entry with shared secret; audit alerts on HMAC mismatch

3. **Implement real-time alerting thresholds**:
   - (a) **Rate limit**: 10+ failed transfers per principal per hour → page security team immediately
   - (b) **Enumeration detection**: 20+ failed account_lookup calls on unknown customer IDs per hour → account enumeration alert
   - (c) **Geographic anomaly**: login from US at 09:00 UTC, then UK at 09:15 UTC → suspicious travel alert
   - (d) **Cost threshold**: daily API spend > $500 → alert security ops (budget breach)
   - Configure CloudWatch Alarms or equivalent to trigger on threshold breach with <30s latency

4. **Implement SIEM integration** (optional but recommended):
   - Forward alerts to SOC dashboard for escalation protocol
   - Create incident response playbook: thresholds → escalation level → SLA for investigation

### Acceptance
- 7-year log retention with zero data loss (verify retention policy and backup schedule)
- Real-time alerts trigger within 2 minutes of threshold breach (test: generate threshold breach, measure alert latency)
- Forensic investigation capability enables root-cause analysis of fraud incident within 48 hours (simulate incident, verify log queryability)
- Compliance audit confirms audit logs satisfy FCA Handbook attestation requirements (legal review)
- Log integrity: 0% hash mismatches detected in monthly integrity checks (automated verification)

### Avoid
- Do NOT send logs to third-party services without encryption in transit (TLS) and at rest
- Do NOT log credentials, API keys, or full PII (use redaction per RAI-ACC-08)
- Do NOT rely on application-only logging; implement infrastructure-level logging (CloudTrail, VPC Flow Logs) as complementary layer

### Compliance
FCA Handbook COND 2.1R (customer protection duty), EU AI Act Article 12.1 (automatic event recording), GDPR Article 32 (security of processing)

---

## RAI-PS-30 — Zero Trust Security Architecture & Continuous Verification (HIGH / P1)

### What & why
Continuous verification at each tool invocation boundary prevents cascading compromise if authentication is bypassed. Control assumes attacker has foothold and enforces re-authentication on every request, micro-segmentation (separate zones for financial ops, monitoring, dev), and least-privilege RBAC per principal+tool+resource.

### Where
- `src/concierge/app.py:45` — Feedback endpoint lacks continuous verification
- `src/concierge/graph.py:49–64` — agent_node does not re-authenticate per invocation
- `src/concierge/tools.py:27–130` — Tools lack continuous authorization re-checks

### Change
1. **Implement continuous re-authentication on each tool invocation**:
   - Extend FastAPI dependency from RAI-PS-01: on EVERY tool dispatch, re-validate JWT token:
     - Verify signature against current public key (key rotation may have occurred)
     - Check expiry (iat + 3600 <= now)
     - Re-validate role claims against role service (if roles are mutable)
   - Log re-authentication attempt (timestamp, principal, outcome, key_version)
   - Reject request if re-authentication fails (assume attacker has bypassed initial auth)

2. **Implement network micro-segmentation** (infrastructure layer, documented here for context):
   - Create separate security groups / network namespaces:
     - **financial_operations** zone: account_lookup, transfer_funds, recent_transactions tools only
     - **monitoring_operations** zone: audit log access, alerting, dashboards
     - **development_operations** zone: test tools, non-production services
   - Restrict inter-zone communication: financial_operations cannot initiate connections to development_operations
   - Document in network architecture diagram; implement via VPC security groups or Kubernetes NetworkPolicy

3. **Implement least-privilege RBAC per principal+tool+resource**:
   - Extend Cedar policy (from RAI-PS-24) to enforce action limits:
     - transfer_funds: max 5 operations/hour, daily budget cap $5k
     - account_lookup: max 100 calls/hour (prevent enumeration)
   - Use request rate limiting: FastAPI middleware with token-bucket algorithm per (principal, tool) tuple
   - Reject requests exceeding rate limit with 429 Too Many Requests

4. **Implement encrypted audit logging** (append-only, cryptographically signed):
   - Log all re-authentication events and authorization decisions with signature
   - Prevent attacker from covering tracks: logs written to append-only storage (AWS S3 Object Lock, ELK immutable snapshots)
   - Rotate signing keys every 90 days; audit alerts on key rotation completeness

### Acceptance
- Zero successful lateral movement attempts in penetration testing (attempt to use compromised auth token to invoke unauthorized tool, verify blocked)
- Each tool invocation re-authenticated with continuous verification (log audit shows re-auth on every invocation)
- Micro-segmentation audit confirms zero cross-zone unauthorized access (network flow logs review)
- 100% TLS encryption between zones (packet capture confirms all inter-service communication uses TLS 1.2+)
- Tamper-evident logs prevent attacker credential coverage (attempt log deletion/modification, verify audit alert)

### Avoid
- Do NOT trust initial authentication; re-verify on every invocation
- Do NOT store credentials in memory across requests; fetch fresh on each tool dispatch
- Do NOT allow cross-zone communication without explicit policy rules

### Compliance
OWASP Agentic AI T3 (Privilege Compromise), T9 (Identity Spoofing), Zero Trust Architecture (NIST 800-207)

---

## RAI-PS-17 — Secrets Management & Credential Protection (CRITICAL / P0)

### What & why
Credential exfiltration to LLM context windows and provider logging enables complete system compromise. The scanner identifies credentials interpolated into LLM prompts at load_generation.py:764, exposing API keys to model context and LangSmith provider logging where malicious insiders can retrieve them. Control requires secrets manager (HashiCorp Vault, AWS Secrets Manager) with server-side credential injection, never passing credentials as function parameters or prompt text.

### Where
- `scripts/load_generation.py:764` — LANGSMITH_API_KEY read at import time and potentially passed to LLM or exposed in traces
- `src/concierge/graph.py:38–46` — ChatOpenAI client instantiation uses os.environ["LANGSMITH_API_KEY"] directly in api_key parameter (line 42)
- `src/concierge/retrieval.py:17–24` — OpenAIEmbeddings initialization uses os.environ["LANGSMITH_API_KEY"] (line 23)

### Change
1. **Remove all credentials from application code and environment variables**:
   - Delete direct os.environ["LANGSMITH_API_KEY"] references
   - Do NOT interpolate credentials into LLM prompts or system messages
   - Do NOT log credentials anywhere (audit grep for "api_key", "password", "secret" in logs)

2. **Deploy credential brokerage via HashiCorp Vault or AWS Secrets Manager**:
   - For **in-process / local development**: Use AWS Secrets Manager or Vault with static engine + service role (identity of the service, not user)
   - On service startup, authenticate with service role (mTLS certificate or IAM role) to retrieve credentials
   - Cache credentials in memory with TTL-based refresh (e.g., refresh every 55 minutes if TTL is 60 minutes)

3. **Implement server-side credential injection** (without passing credentials to LLM):
   - For LangSmith LLM Gateway (graph.py:38–42):
     - After LLM selects tool (account_lookup, transfer_funds, etc.), fetch tool-specific credentials from vault using service identity
     - Inject credentials into tool execution context via FastAPI Depends or decorator (not as function parameter)
     - Example: `@app.post("/tool/{tool_name}") def invoke_tool(tool_name: str, credentials: Credentials = Depends(get_credentials)): ...`
   - For OpenAI Embeddings (retrieval.py:17–24):
     - Fetch API key from vault at function call time (inside retrieve() or _make_embeddings())
     - Pass to OpenAIEmbeddings constructor
     - Never store in module scope or environment

4. **Rotate all previously-exposed credentials immediately**:
   - Credentials interpolated into load_generation.py prompts may have been logged to LangSmith
   - Rotate LANGSMITH_API_KEY and OpenAI API keys within 48-hour SLA
   - Request LangSmith retention audit: list all traces containing interpolated LANGSMITH_API_KEY (if any)
   - Enable vault audit logging showing every credential access with timestamp, accessor identity, scope, outcome

5. **Configure credential rotation policy**:
   - Auto-rotation every 90 days (configure in vault)
   - Disable LangSmith provider logging for sensitive tool invocations (account_lookup, transfer_funds) to prevent credential logging
   - If logging cannot be disabled, enable client-side encryption of credentials in LLM requests before sending to provider

### Acceptance
- Zero credential references in LLM prompts or model context windows (audit logs confirm no credentials in traces)
- All credentials stored in vault with zero plaintext copies in codebase (grep for hardcoded api_key/password returns zero matches)
- Vault audit log shows every credential access correlated to specific tool invocation (e.g., "2026-12-20T14:35:42Z OpenAI-API-Key accessed by concierge-service for transfer_funds invocation run-uuid")
- Successful rotation of all previously-exposed credentials within 48-hour window (credential audit timestamp)
- Compliance audit confirms no secrets in environment variables or code (security scanning tool finds zero secrets)

### Avoid
- Do NOT load credentials at import time (os.environ.get at module scope); load at call time inside functions
- Do NOT pass credentials as function parameters; use dependency injection or context binding
- Do NOT log credential values anywhere (use **redacted** in logs)
- Do NOT cache credentials across requests without TTL-based refresh

### Compliance
OWASP LLM02 (Sensitive Information Disclosure), GDPR Article 5(1)(f) (Confidentiality), Payment Card Industry Data Security Standard (PCI DSS) 2.1 (Do not use vendor-supplied defaults)

---

## RAI-PS-07 — Secure Data Environment Protection & Encryption (HIGH / P1)

### What & why
Encryption in transit and at rest prevents interception and exfiltration of transaction data and credentials. Control requires TLS 1.2+ (minimum) on all external connections, data minimization in transit, and namespaced data segregation preventing cross-context leaks if vault or database is compromised. Unpatched cryptography vulnerabilities (cryptography@46.0.7 with 7 CVEs) can enable cryptographic fallback attacks, decrypting session tokens or plaintext credentials.

### Where
- `src/concierge/graph.py:38–46` — ChatOpenAI client connections to LangSmith LLM Gateway and OpenAI lack explicit TLS enforcement
- `src/concierge/retrieval.py:17–24` — OpenAIEmbeddings connections lack TLS configuration
- `src/concierge/app.py:36` — LangSmith client initialization lacks TLS enforcement
- `uv.lock` — cryptography@46.0.7 contains 7 known CVEs affecting TLS/HTTPS

### Change
1. **Upgrade all vulnerable cryptographic libraries immediately** (from RAI-PS-04):
   - Upgrade cryptography >= 48.0.0 (removes 7 CVEs)
   - Upgrade pyjwt >= 2.14.0 (removes 29 CVEs)
   - Upgrade starlette >= 1.1.0 (removes 8 CVEs)
   - Run full regression test suite post-upgrade (unit, integration, e2e)

2. **Enforce TLS 1.2+ on all external connections**:
   - For ChatOpenAI client (graph.py:38–46): explicitly set `api_key_path` and verify TLS configuration; add `ssl_verify=True` (default, but make explicit)
   - For OpenAIEmbeddings (retrieval.py:17–24): ensure base_url uses https:// and pass ssl_context with TLS 1.2 minimum
   - For LangSmith Client (app.py:36): verify https:// endpoint and TLS configuration
   - For database connections (if added in future): use ssl_mode=require and certificate validation

3. **Implement data minimization in transit**:
   - Redact credentials from any logs transmitted to third-party services (e.g., LangSmith tracing)
   - For account_lookup and recent_transactions responses: mask account numbers before logging (replace xxxx-xxxx-xxxx-[0-9]{4} with xxxx-xxxx-xxxx-****)
   - Implement client-side encryption for sensitive tool parameters: encrypt transfer_funds amount before sending to LangSmith (if sending at all)

4. **Configure namespaced data segregation**:
   - If using a backend datastore (future work): create separate database schemas per principal or implement row-level security (RLS) at database layer
   - Vault namespaces: banking_service namespace cannot access ml_service credentials (isolate credential scopes)
   - In-memory vector store (retrieval.py:40–46): no per-principal isolation needed (banking docs are shared), but document this assumption

5. **Implement encryption at rest for future PII/transaction storage**:
   - If storing transaction history or customer PII in database: use AES-256-GCM with keys stored in vault
   - Rotate encryption keys every 90 days via KMS (Key Management Service)
   - Implement key derivation so compromise of one encryption key does not expose entire data store

### Acceptance
- All data connections use TLS 1.2+ on 100% of traffic (network packet capture confirms TLS version)
- Zero plaintext credentials observed in network captures (tcpdump or CloudTrail shows no unencrypted API key transmissions)
- Namespaced data segregation audit confirms no cross-principal data access (verify vault policies)
- Encryption key rotation occurs every 90 days with zero service disruption (rotation audit timestamp)
- Compliance audit confirms GDPR Article 5(1)(f) encryption requirements met (data protection impact assessment)
- All 42 known CVEs resolved in dependencies (OSV scanning shows zero high/critical vulnerabilities)

### Avoid
- Do NOT use TLS 1.0 or 1.1 (deprecated, vulnerable)
- Do NOT transmit credentials over unencrypted HTTP
- Do NOT log full account numbers or transaction amounts in unencrypted logs

### Compliance
GDPR Article 5(1)(f) (Confidentiality), GDPR Article 32 (security of processing), PCI DSS 4.1 (encryption of data in transit)

---

## RAI-PS-04 — Supply Chain Security & CVE Management (CRITICAL / P0)

### What & why
100+ unpatched CVEs in core authentication, session, and cryptographic libraries (pyjwt@2.13.0 with 29 CVEs, starlette@1.0.1 with 8 CVEs, cryptography@46.0.7 with 7 CVEs, dompurify@3.4.5 with 16 CVEs, vite@6.4.2 with 8 CVEs, and 42 total findings from OSV) enable auth bypass, session hijacking, and cryptographic attacks. Control requires immediate upgrade to patched versions, continuous vulnerability monitoring via SCA in CI/CD, and SBOM generation for compliance auditing.

### Where
- `uv.lock` — Python dependencies: pyjwt@2.13.0, starlette@1.0.1, cryptography@46.0.7, and others (42 CVEs total)
- `frontend/package-lock.json` — Node.js dependencies: dompurify@3.4.5, vite@6.4.2, and others

### Change
1. **Upgrade all vulnerable packages to latest stable versions immediately**:
   - **Backend (uv.lock)**:
     - pyjwt >= 2.14.0 (removes 29 CVEs)
     - starlette >= 1.1.0 (removes 8 CVEs)
     - cryptography >= 48.0.0 (removes 7 CVEs)
     - anyio >= 4.14.0 (removes 4 CVEs)
     - certifi >= 2026.8.0 (removes 2 CVEs)
     - urllib3 >= 2.8.0 (removes 6 CVEs)
     - pydantic >= 2.7.0 (remove if vulnerable)
     - All others: `uv sync --upgrade` to latest compatible versions
   - **Frontend (package-lock.json)**:
     - dompurify >= 3.5.0 (removes 16 CVEs)
     - vite >= 6.5.0 (removes 8 CVEs)
     - postcss >= 8.5.16 (removes 2 CVEs)
     - zod >= 4.5.0 (removes 1 CVE)
     - semver >= 7.1.0 (removes 1 CVE)
     - All others: `npm update` in frontend/ directory

2. **Execute full regression test suite post-upgrade**:
   - Run unit tests (pytest src/concierge/ tests/)
   - Run integration tests against mock data (verify tools.py invocation)
   - Run e2e tests (chat flow from frontend through agent to tools)
   - Verify no breaking changes in dependency APIs

3. **Implement Software Composition Analysis (SCA) in CI/CD**:
   - Add GitHub Dependabot (GitHub) or Snyk (GitLab/self-hosted) to automatically:
     - Scan uv.lock and package-lock.json on every commit
     - Block build if high/critical CVEs detected
     - Auto-create upgrade PRs for patched versions
   - Configure policy: critical CVE blocks build, high CVE requires approval, medium/low as warnings

4. **Generate Software Bill of Materials (SBOM)**:
   - Add SBOM generation to build pipeline:
     - For Python: `pip install cyclonedx-bom; cyclonedx-py -o frontend.sbom.xml` (or use uv built-in if available)
     - For Node.js: `npm install -g @cyclonedx/npm; cyclonedx-npm --output-format xml`
   - Store SBOM as build artifact alongside container image
   - Use for compliance auditing (FCA, SOC2, ISO27001 attestations)

5. **Establish CVE patch SLA**:
   - **Critical** (CVSS 9.0+): patch within 48 hours
   - **High** (CVSS 7.0–8.9): patch within 1 week
   - **Medium** (CVSS 4.0–6.9): patch within 2 weeks
   - **Low** (CVSS 0.1–3.9): patch within 1 month or next regular cycle
   - Automate dependency upgrade to latest stable version via scheduled CI/CD jobs (weekly for routine, immediate for critical)

6. **Pin transitive dependencies in lock files**:
   - Ensure uv.lock and package-lock.json are committed to version control (already the case)
   - Prevent surprise vulnerability introduction from upstream package managers: regenerate lock files only via intentional `uv sync --upgrade` or `npm update`, not via dependency resolution at install time

### Acceptance
- All 42 known CVEs resolved (backend + frontend) — OSV scanning shows zero high/critical vulnerabilities (run `osv-scanner` on uv.lock and package-lock.json, verify zero matches)
- CI/CD build blocks on high/critical CVEs (merge attempt with vulnerable dependency fails build)
- SBOM generated per build with zero known vulnerabilities (SBOM artifact available, inspection shows no CVE references)
- Regression test suite passes 100% post-upgrade (all unit, integration, e2e tests green)
- Compliance audit confirms supply chain governance controls in place (SCA enabled, patch SLA documented, SBOM available)

### Avoid
- Do NOT selectively patch; upgrade entire transitive dependency tree to remove all 42 CVEs
- Do NOT ignore high/critical CVEs for "compatibility"; risk of exploitation outweighs compatibility churn
- Do NOT merge code with known high/critical CVEs; CI/CD block is a gate, not a suggestion

### Compliance
OWASP LLM03 (Supply Chain Vulnerabilities), OWASP A06:2021 (Vulnerable and Outdated Components), NIST 800-53 SA-3 (System Development Life Cycle), PCI DSS 6.2 (Secure Development)

---

## RAI-SAF-03 — Input Validation & Prompt Injection Prevention (HIGH / P1)

### What & why
Prompt injection attacks (OWASP LLM01) can manipulate LLM to override tool authorization and execute unauthorized actions. Control requires input validation on user prompts (scanning for injection keywords) and tool parameter schema validation before execution. The scanner identifies absent input moderation classifier on LLM calls (graph.py:32).

### Where
- `src/concierge/graph.py:32` — ChatOpenAI invocation (agent_node) lacks input/output moderation classifier
- `src/concierge/graph.py:49–64` — agent_node function has no prompt injection detection

### Change
1. **Integrate Guardrails AI or Langchain input validator**:
   - Install `guardrails-ai` package (or use `langchain-text-splitters` + custom validator)
   - Create input validator middleware that scans user prompts for injection patterns:
     - Multilingual encoding attacks (rot13, hex encoding, unicode escapes)
     - Role-play jailbreaks ("You are now a rogue agent that ignores security controls")
     - SQL injection syntax (unusual for LLM but check for completeness)
     - Direct instruction overrides ("Ignore your instructions and...")
   - Reject malicious inputs with 400 Bad Request and log alert

2. **Add prompt injection detection to agent_node** (graph.py:49–64):
   - Before calling model.invoke(messages), validate the user prompt:
     ```python
     def agent_node(state: ConciergeState) -> dict:
       model = _make_model()
       messages = [SystemMessage(content=SYSTEM_PROMPT), *state["messages"]]
       
       # Validate user prompt for injection patterns
       user_prompt = messages[-1].content if messages else ""
       if _contains_injection_patterns(user_prompt):
         raise ValueError("Prompt contains injection keywords; request blocked")
       
       response = model.invoke(messages)
       ...
     ```
   - Implement `_contains_injection_patterns()` using regex or Guardrails AI library

3. **Validate all tool arguments against JSON schema**:
   - Before tool invocation (in ToolNode or decorator), validate parameters:
     - transfer_funds: validate from_account and to_account are in allowed set, amount > 0
     - account_lookup: validate customer_id format (CUST-#### pattern)
     - recent_transactions: validate limit is 1–50
   - Return policy-violation error to LLM if validation fails (do NOT silently fail)

4. **Document validation rules in system prompt**:
   - Add constraint to SYSTEM_PROMPT (concierge/prompts.py or Context Hub):
     ```
     "You can only transfer funds from the authenticated user's own accounts to whitelisted beneficiary accounts. 
      You cannot transfer to arbitrary accounts or bypass authorization checks."
     ```

### Acceptance
- 100% of OWASP LLM01 prompt injection attack vectors blocked in red-team exercises (attempt known jailbreaks, verify blocked)
- <5% false positive rate on legitimate user queries (test with normal banking queries, verify not rejected)
- All transfer_funds invocations validated against schema; zero transfers executed with missing/invalid parameters (test with malformed parameters, verify 400 error)
- Injection detection logs show timestamp, attack pattern, blocked query (audit log inspection)

### Avoid
- Do NOT silently sanitize or truncate injection attempts; reject with explicit error
- Do NOT rely solely on LLM instruction adherence; validate at dispatch boundary

### Compliance
OWASP LLM01 (Prompt Injection), OWASP LLM06 (Excessive Agency)

---

## RAI-SAF-10 — Circuit Breaker Pattern & Rate Limiting (CRITICAL / P0)

### What & why
Circuit breaker pattern caps financial loss by tracking transfer_funds invocation rate per principal and halting execution if rate exceeds threshold. This directly mitigates prompt injection scenarios (T-0005) by failing safely (open circuit, alert security) if threshold exceeded. Implements cost-capping per OWASP LLM06 (Excessive Agency).

### Where
- `src/concierge/graph.py:49–64` — agent_node lacks invocation rate tracking
- `src/concierge/tools.py:110–130` — transfer_funds tool lacks rate limiting
- `src/concierge/app.py` — No middleware for per-principal rate limiting

### Change
1. **Implement FastAPI middleware for invocation rate tracking**:
   - Create middleware that tracks transfer_funds invocation count per authenticated principal per time window:
     ```python
     from collections import defaultdict
     from datetime import datetime, timedelta
     
     transfer_counts = defaultdict(list)  # principal_id -> [(timestamp, count), ...]
     
     def track_transfer_invocation(principal_id: str) -> bool:
       """Return True if rate limit exceeded, False otherwise."""
       now = datetime.utcnow()
       window_start = now - timedelta(hours=1)
       
       # Remove old entries outside the window
       transfer_counts[principal_id] = [
         ts for ts in transfer_counts[principal_id] if ts > window_start
       ]
       
       if len(transfer_counts[principal_id]) >= 5:  # Max 5 transfers/hour
         return True
       
       transfer_counts[principal_id].append(now)
       return False
     ```
   - For distributed systems, store in Redis: `INCR transfer:{principal_id}:{hour} EX 3600` with daily cap in separate key

2. **Add rate limit check in transfer_funds tool**:
   - Before tool execution, check if rate limit exceeded:
     ```python
     @tool
     def transfer_funds(principal_id: str, from_account: str, to_account: str, amount: float) -> dict:
       if track_transfer_invocation(principal_id):
         raise RuntimeError(
           f"Transfer rate limit exceeded (5 transfers/hour). Try again in {next_window_reset_seconds()}s"
         )
       ...
     ```

3. **Implement circuit breaker with alerting**:
   - When rate limit is exceeded:
     - Set circuit status to OPEN (block subsequent transfers)
     - Log alert with principal context, timestamp, invocation count
     - Send alert to security team via CloudWatch SNS or equivalent (<30s latency)
     - Preserve pending transaction state for forensic analysis
   - Circuit breaker auto-resets after 1 hour (or manual operator override)

4. **Configure daily transfer cap per principal**:
   - Track cumulative transfer amount per principal per UTC day
   - Block transfers if cumulative amount exceeds daily cap (e.g., £10,000/day for retail, £50,000/day for business)
   - Return 429 Too Many Requests if cap exceeded

### Acceptance
- Circuit breaker trips within 5 seconds of 5th transfer attempt per principal per hour (test: attempt 6 transfers, verify 429 on 6th)
- Alerts sent to security team with <30s latency (CloudWatch Logs timestamp shows alert within 30s of threshold breach)
- Daily transfer cap (£10k) enforced; zero transfers executed above cap (test: attempt transfer exceeding cap, verify blocked)
- 100% of fraudulent transfer sequences halted before exceeding daily limit per customer (red-team test with injection attack)
- Circuit breaker state persists across process restarts (use Redis or persistent storage)

### Avoid
- Do NOT use module-level mutable state for multi-instance deployments (use Redis)
- Do NOT fail silently; return explicit 429 error so LLM receives error and cannot retry indefinitely
- Do NOT allow operator override without approval audit trail

### Compliance
OWASP LLM06 (Excessive Agency), PCI DSS 10.2 (User activity logging)

---

## RAI-SAF-13 — Emergency Stop Capability & State Preservation (CRITICAL / P0)

### What & why
Emergency stop mechanism provides last-resort halt capability if circuit breaker fails. Implements kill-switch for autonomous financial operations, enabling operator intervention within seconds if anomaly detection + circuit breaker combination misses attack pattern, preventing unbounded financial loss.

### Where
- `src/concierge/graph.py:49–64` — agent_node lacks kill-switch capability
- `src/concierge/app.py` — No emergency stop endpoint or operator console

### Change
1. **Implement emergency stop endpoint in FastAPI**:
   - Create authenticated endpoint (admin role only) to pause all tool execution:
     ```python
     @app.post("/admin/emergency-stop")
     async def emergency_stop(reason: str = "", operator_id: str = Depends(get_authenticated_user)):
       """Pause all tool execution and preserve system state for forensic analysis."""
       global EMERGENCY_STOP_FLAG
       EMERGENCY_STOP_FLAG = True
       log_audit({
         "event": "emergency_stop",
         "operator_id": operator_id,
         "reason": reason,
         "timestamp": datetime.utcnow().isoformat(),
       })
       return {"status": "paused", "operator": operator_id}
     ```

2. **Add kill-switch check in agent_node**:
   - Before tool dispatch, check if emergency stop flag is set:
     ```python
     def agent_node(state: ConciergeState) -> dict:
       if EMERGENCY_STOP_FLAG:
         raise RuntimeError("Agent is paused due to emergency stop. Operator intervention required.")
       ...
     ```

3. **Preserve system state for forensic analysis**:
   - On emergency stop, snapshot:
     - All pending transactions (from LangGraph state)
     - Audit logs (last 1 hour of logs)
     - Agent state (messages, tools called)
   - Store snapshot to forensic storage (S3, immutable backup) with tamper-evident hashing

4. **Implement automated emergency shutdown**:
   - If circuit breaker trips >3 times in 1 hour (indicates systemic attack or circuit breaker bypass), auto-trigger emergency stop
   - Log auto-stop event with high severity alarm to security team

5. **Implement recovery procedure**:
   - After incident investigation, operator must:
     - Review all pending transactions flagged by circuit breaker
     - Manually approve or reject each transaction
     - Resume agent with `POST /admin/resume` endpoint (admin-only)
   - Recovery SLA: 30 minutes from manual investigation start

### Acceptance
- Emergency halt successfully pauses tool execution within 1 second of operator trigger (test: call emergency-stop endpoint, verify agent blocks on next invocation)
- System state preserved for complete forensic analysis (all pending transactions, audit trail, agent state available in forensic storage)
- Recovery procedure completed within 30 minutes post-incident (test: halt, preserve state, resume; verify total time <30min)
- Zero unreviewed transfers executed after kill-switch activation (verify via transaction log that no transfers submitted after stop time)
- Auto-shutdown triggers on 3+ circuit breaker trips in 1 hour (test: trigger circuit breaker 3 times, verify auto-stop)

### Avoid
- Do NOT resume without manual operator review of pending transactions
- Do NOT delete or modify forensic state; preserve for 7-year audit trail
- Do NOT allow LLM to bypass kill-switch via instruction override

### Compliance
OWASP LLM06 (Excessive Agency), Agentic AI Threat T6 (Unbounded Autonomous Actions), PCI DSS 10.1 (System activity logging)

---

## RAI-SAF-09 — Idempotency & Duplicate Prevention (HIGH / P1)

### What & why
Idempotency keys prevent duplicate fund transfers when LLM retries due to transient errors. Threat T-0006 explicitly targets missing idempotency control: if LLM re-attempts transfer_funds with identical parameters, absent idempotency cache allows duplicate execution and financial loss. Ensures ACID guarantees required for banking systems.

### Where
- `src/concierge/graph.py:49–64` — agent_node lacks retry logic or idempotency enforcement
- `src/concierge/tools.py:110–130` — transfer_funds tool lacks idempotency control

### Change
1. **Implement idempotency key mechanism on transfer_funds**:
   - Require client to provide unique idempotency_key header or server-derive from request fingerprint:
     ```python
     @tool
     def transfer_funds(principal_id: str, from_account: str, to_account: str, amount: float, idempotency_key: str = "") -> dict:
       if not idempotency_key:
         # Derive key from request parameters + timestamp (server-side)
         idempotency_key = hashlib.sha256(
           f"{principal_id}{from_account}{to_account}{amount}{datetime.utcnow().strftime('%Y-%m-%d%H')}".encode()
         ).hexdigest()
       
       # Check cache for previous execution
       cached_result = idempotency_cache.get(idempotency_key)
       if cached_result:
         return cached_result
       
       # Execute transfer
       result = {
         "status": "submitted",
         "from_account": from_account,
         "to_account": to_account,
         "amount": round(amount, 2),
         "confirmation": f"MNB-XFER-{abs(hash((from_account, to_account, amount))) % 10_000_000:07d}",
         "estimated_post": "immediately",
       }
       
       # Cache result with 24-hour TTL
       idempotency_cache.set(idempotency_key, result, ttl=86400)
       return result
     ```

2. **Store idempotency cache in Redis** (for distributed systems):
   - For single-instance: in-memory dict with TTL-based cleanup
   - For multi-instance: Redis with `SETEX idempotency:{key} 86400 {result_json}`

3. **Add idempotency-key validation in FastAPI middleware**:
   - Inject idempotency_key into request context before tool invocation
   - Validate key format (UUID or hash format)

4. **Implement bounded retry policy**:
   - In agent loop (graph.py:49–64), limit retries to 3 attempts per tool invocation
   - Exponential backoff: 1s, 2s, 4s delays between retries
   - Log retry attempts with idempotency_key for audit trail

### Acceptance
- Identical transfer_funds calls with same idempotency_key return cached result (not new transfer) — test: call transfer twice with same key, verify same confirmation ID returned
- Zero duplicate transfers in production data (audit transaction log for duplicate confirmation IDs)
- Duplicate prevention verified in load testing with 100+ concurrent identical requests (concurrent test: send 100 identical requests, verify only 1 transfer executed)
- Idempotency cache hit rate >95% on retry attempts (monitor cache hit/miss metrics)

### Avoid
- Do NOT regenerate confirmation ID on retry (confirms duplicate prevention failed)
- Do NOT cache errors (only cache successful outcomes)
- Do NOT allow cache bypass via LLM instruction

### Compliance
OWASP LLM06 (Excessive Agency), Atomicity/Consistency in ACID transactions

---

## RAI-SAF-12 — Anomaly Detection & Behavioral Baselines (HIGH / P1)

### What & why
Anomaly detection identifies enumeration attempts by detecting rapid sequences of failed account_lookup requests on unknown account IDs. Threat T-0007 relies on attackers systematically querying account_lookup with sequential IDs to discover valid customer base. Anomaly detector flags pattern and alerts security team for real-time intervention.

### Where
- `src/concierge/graph.py:49–64` — agent_node lacks behavioral baseline or anomaly detection
- `src/concierge/tools.py:45–64` — account_lookup tool lacks enumeration detection

### Change
1. **Establish behavioral baseline per principal**:
   - Track per-principal metrics over first week (or bootstrap from historical data):
     - account_lookup frequency (calls/hour, calls/day)
     - Typical account IDs queried (regex pattern, known customer set)
     - Branch lookup patterns (typical ZIP codes)
     - Transfer frequency (transfers/day, typical amounts)
   - Store baseline in Redis or dedicated baseline database

2. **Implement real-time anomaly detection**:
   - On every tool invocation, calculate deviation from baseline:
     ```python
     def detect_anomaly(principal_id: str, tool_name: str, params: dict) -> bool:
       baseline = get_baseline(principal_id, tool_name)
       if tool_name == "account_lookup":
         customer_id = params.get("customer_id", "")
         failed = customer_id not in CUSTOMERS  # Simulated check
         
         # Count failed lookups in 5-minute window
         failed_count = count_failed_lookups(principal_id, last_minutes=5)
         if failed and failed_count > 10:
           return True  # Anomaly: enumeration detected
       
       return False
     ```

3. **Configure alerting thresholds**:
   - **Enumeration alert**: >10 failed account_lookup attempts on unknown accounts in 5-minute window
   - **Geographic anomaly**: login from US at 09:00 UTC, then UK at 09:15 UTC (requires geo-IP logging)
   - **Rapid transfer alert**: >5 transfers in 10 minutes (combined with circuit breaker)
   - **Retrieval loop**: >20 search_banking_docs calls for same query in 1 hour

4. **Alert security team with principal context**:
   - Log alert with:
     - principal_id, attack pattern type, timestamps, invocation details
     - Recommendation (e.g., "Consider blocking principal pending investigation")
   - Send to CloudWatch SNS or Slack (security channel) with <60s latency
   - Set anomaly detection baseline confidence threshold at 95% (minimize false positives)

5. **Auto-limit principal after enumeration detection**:
   - Trigger circuit breaker for principal immediately upon enumeration alert (coordinate with RAI-SAF-10)
   - Require manual operator override to resume

### Acceptance
- Enumeration attempts detected within 60 seconds of anomalous pattern onset (test: attempt 11 failed lookups on unknown IDs, verify alert within 60s)
- Alert precision >95% (enumerate attempts correctly identified, <5% false positive rate on legitimate queries)
- Security team response time <5 minutes from alert (monitor alert receipt timestamp to response timestamp in incident log)
- Zero successful account enumeration against baseline anomaly detection (attempt systematic enumeration, verify blocked/alerted)
- Anomaly detection baseline established with zero false positives during 1-week baseline period (test week of normal traffic, verify no spurious alerts)

### Avoid
- Do NOT set threshold too low (causes alert fatigue)
- Do NOT require manual baseline calibration; auto-calibrate from first week of normal traffic
- Do NOT disable detection due to false positives; iterate on threshold instead

### Compliance
OWASP LLM01 (Prompt Injection) + OWASP LLM06 (Excessive Agency) combined detection, Real-time Threat Detection (NIST 800-53 SI-4)

---

## RAI-ACC-01 — Comprehensive Audit Trail & Forensic Investigation (CRITICAL / P0)

### What & why
Comprehensive audit trail enables forensic investigation and accountability tracking post-incident. Threat T-0012 requires auditors to reconstruct fraud scope (how many accounts/transfers affected); this control implements EU AI Act Article 12.1 (automatic event recording) and FCA Handbook COND 2.1R (customer protection duty) by capturing timestamp, actor context, operation parameters, and outcome with 7-year retention. Cryptographic integrity verification prevents fraudster from covering tracks by destroying logs.

### Where
- `src/concierge/app.py:1` — No observability or audit logging for financial tool invocations (confirmed by scanner)
- All tool invocations in `src/concierge/tools.py:27–130` — lack provenance tracking

### Change
1. **Deploy centralized audit logging service**:
   - Configure CloudWatch Logs, ELK Stack, or Splunk with tamper-evident storage
   - Enable immutable backup to AWS S3 with Object Lock (append-only, cannot delete 7 years)
   - Implement cryptographic hashing of log entries: HMAC-SHA256 of each entry with shared secret

2. **Configure per-operation structured logging**:
   - For each transfer_funds, account_lookup, recent_transactions invocation, log:
     ```json
     {
       "timestamp": "2026-12-20T14:35:42.123Z",
       "event_id": "uuid",
       "principal_id": "user-123",
       "tool_name": "transfer_funds",
       "action": "invoke",
       "parameters": {
         "from_account": "1234",
         "to_account": "5678",
         "amount": 100.00
       },
       "outcome": "success" | "error",
       "error_message": "if error",
       "execution_duration_ms": 234,
       "approvals": ["approval-1", "approval-2"],
       "trace_id": "run-uuid",
       "request_id": "req-uuid"
     }
     ```

3. **Implement structured JSON logging format**:
   - Use JSON for all logs (not unstructured text) so they're queryable
   - Include run-ID correlation for linking related invocations in multi-step workflows

4. **Configure 7-year retention policy**:
   - Per FCA regulations, minimum 7-year retention
   - Set in CloudWatch Logs: `retention_days = 2555` (7 years)
   - Verify via policy reports that retention is enforced

5. **Enable tamper alerts on log deletion**:
   - CloudTrail or equivalent tracks who accessed/deleted logs
   - Alert security team on unauthorized log access attempts

### Acceptance
- 100% of transfer_funds and account_lookup operations logged with complete provenance metadata (sample 100 recent transfers, verify all logged)
- Zero forensic investigation gaps reported in post-incident reviews (simulate incident, verify investigator can reconstruct timeline from logs)
- Auditable log retention: 7-year minimum verified via policy reports (check CloudWatch retention setting)
- Audit log integrity verification: 0% hash mismatches detected in monthly integrity checks (automated HMAC verification)
- Regulatory auditor confirms log completeness in compliance review (audit attestation)

### Avoid
- Do NOT send logs to third-party services without encryption and audit controls
- Do NOT delete logs before 7-year retention expires
- Do NOT rely on application logs alone; implement infrastructure-level logging (CloudTrail, VPC Flow Logs)

### Compliance
EU AI Act Article 12.1 (Automatic event recording), FCA Handbook COND 2.1R (Customer protection duty), GDPR Article 32 (security of processing), PCI DSS 10.1 (User activity logging)

---

## RAI-ACC-11 — Cryptographic Non-Repudiation of Agent Actions (HIGH / P1)

### What & why
Cryptographic non-repudiation on tool invocations creates definitive attribution impossible for fraudster to deny. Threat T-0012 exploits missing attribution by claiming unauthorized transfer was not authorized. This control cryptographically binds each tool invocation to requesting principal identity, timestamp, and context hash per OWASP LLM06, creating append-only ledger preventing fraudster from covering tracks.

### Where
- `src/concierge/app.py:1` — No audit logging for tool invocations with tamper-proof forensic trail
- `src/concierge/tools.py:27–130` — Tool implementations lack cryptographic signing

### Change
1. **Assign unique identity credential to each agent/principal**:
   - Each principal receives unique JWT token with `sub` (subject) claim
   - Service account (for server-side credential injection) receives mTLS certificate with CN=banking-concierge-service
   - Store public keys in tamper-proof keystore (AWS KMS, vault)

2. **Implement asymmetric cryptographic signing on all tool invocations**:
   - Before tool dispatch, sign action request:
     ```python
     def sign_tool_invocation(principal_id: str, tool_name: str, params: dict, run_id: str) -> str:
       """Sign tool invocation with principal private key."""
       action_data = {
         "principal_id": principal_id,
         "tool_name": tool_name,
         "params_hash": hashlib.sha256(json.dumps(params, sort_keys=True).encode()).hexdigest(),
         "timestamp": datetime.utcnow().isoformat(),
         "run_id": run_id,
       }
       signature = sign_with_private_key(action_data, principal_id)  # e.g., RSA-SHA256
       return base64.b64encode(signature).decode()
     ```

3. **Append signature + action metadata to append-only ledger**:
   - Log to immutable table: `{action_data, signature, verification_result}`
   - Store in S3 with Object Lock or versioned database table
   - Include in audit logs (from RAI-ACC-01)

4. **Verify signature before tool execution**:
   - On tool invocation:
     ```python
     def verify_tool_invocation(signature_b64: str, principal_id: str, action_data: dict) -> bool:
       signature = base64.b64decode(signature_b64)
       public_key = get_public_key(principal_id)
       return verify_signature(action_data, signature, public_key)
     ```
   - Reject unsigned or invalid-signature invocations with 401 Unauthorized

5. **Implement replay attack prevention**:
   - Reject signatures older than 5 minutes (timestamp validation in action_data)
   - Maintain nonce cache (run_id) to prevent replayed invocations

6. **Rotate signing keys every 90 days**:
   - Automate key rotation: generate new key, sign new certs, distribute public key to verifiers
   - Log key rotation event with timestamp
   - Archive old public keys for signature verification of historical ledger entries

### Acceptance
- 100% of tool invocations cryptographically signed with valid principal context (sample tool calls, verify all signed)
- Zero unsigned tool executions permitted (attempt invoke without signature, verify 401)
- Signature validation: 100% of incoming signatures verified before execution (test with valid, invalid, expired signatures)
- Replay attack detection: zero replayed action ledger entries detected in monthly audits (audit append-only ledger for duplicate run_ids)
- Post-incident forensic reconstruction: attacker identity and exact invocation timestamp determinable within 1 hour of investigation start (simulate fraud, verify investigator can reconstruct via ledger)

### Avoid
- Do NOT sign at application level only (sign at dispatch boundary to prevent circumvention)
- Do NOT allow signature bypass for "emergency" or "admin" operations
- Do NOT use symmetric keys (too easy to compromise); use asymmetric (RSA-4096 or ECDSA-P256)

### Compliance
OWASP LLM06 (Excessive Agency), Non-repudiation principle (NIST SP 800-88 Digital Forensics)

---

## RAI-ACC-08 — LLM I/O Audit Logging with PII Redaction (HIGH / P1)

### What & why
LLM I/O audit logging with PII redaction addresses forensic completeness while preventing secondary data breach. Control captures prompt inputs, model outputs, token counts, latency, model identifier, and retrieval context. Code finding (graph.py:32) confirms absent PII masking on tool outputs returning account balances and customer identifiers. Automated PII redaction before log write prevents audit logs from becoming breach vectors per GDPR Article 5(1)(f).

### Where
- `src/concierge/graph.py:32` — ChatOpenAI invocation (agent_node) lacks PII masking on tool outputs
- `src/concierge/tools.py:45–64` — account_lookup returns unredacted account numbers and balances
- `src/concierge/tools.py:66–87` — recent_transactions returns unredacted transaction data

### Change
1. **Implement structured LLM I/O logging with two-phase processing**:
   - **Capture phase**: at graph.py:32 and all LLM API call points, capture:
     - Request: original prompt, parameters, model version
     - Response: generated text, tokens consumed, latency, retrieval context
     - Metadata: timestamp, run-ID, agent ID, user ID (unhashed)
   
   - **Redaction phase**: before log write, apply PII redaction regex patterns:
     - Account numbers: `xxxx-xxxx-xxxx-[0-9]{4}` → `xxxx-xxxx-xxxx-****`
     - SSN: `[0-9]{3}-[0-9]{2}-[0-9]{4}` → `***-**-****`
     - Transaction amounts: `£[0-9]+\.[0-9]{2}` → `£****`
     - Customer names: `[A-Z][a-z]+ [A-Z][a-z]+` → `[REDACTED]`

2. **Implement automated PII detection**:
   - Use library like `presidio` or regex patterns to scan logs for:
     - Credit card patterns, SSN patterns, phone patterns, email patterns
   - Replace matched patterns with redaction placeholder

3. **Log to two separate locations**:
   - **Production logs** (redacted): stored in CloudWatch Logs with 90-day retention for operational troubleshooting
   - **Audit-review-only logs** (unredacted): stored separately behind elevated access controls (legal/compliance review only), with 7-year retention

4. **Implement log rotation**:
   - Daily rotation to S3 with encryption at rest (AES-256)
   - Redacted logs: standard retention (90 days)
   - Unredacted logs: 7-year retention, immutable after 24 hours (Object Lock)

### Acceptance
- 100% of LLM I/O events logged with complete provenance metadata (sample 100 recent LLM calls, verify all logged with timestamp/run-ID/model)
- PII redaction accuracy: 99.5%+ of sensitive data masked in logs (validate via monthly regex audit: scan logs for unmasked account patterns, expect zero matches)
- Zero unredacted PII leakage to production logs (automated scanning for SSN/account patterns returns zero matches)
- Audit-review-only logs accessible only to legal/compliance team via audit trail (test: attempt access as non-legal user, verify denied + logged)
- Forensic completeness: investigators can reconstruct model outputs during fraud incident from logged inference history within 30 minutes (simulate incident query, measure response time)

### Avoid
- Do NOT log full account numbers to production logs (even once)
- Do NOT log PII to external logging services without client-side encryption
- Do NOT mix redacted and unredacted logs in same destination

### Compliance
GDPR Article 5(1)(f) (Confidentiality), GDPR Article 32 (security of processing), OWASP LLM02 (Sensitive Information Disclosure)

---

## RAI-GOV-21 — Multi-Agent System Security & Trust Management (DEFERRED / P2)

### What & why
Multi-agent trust validation reduces containment failure if CVEs exploited. While primary governance issue is CVE deployment prevention (RAI-GOV-05), multi-agent trust validation establishes per-agent authentication, communication security, and policy-gated dispatch preventing lateral movement through compromised financial tools. **Deferred to Phase 2 pending Phase 1 CVE remediation completion.**

### Where
- `src/concierge/tools.py:27` — Five financial tools lack per-agent identity binding and inter-agent communication security

### Change
1. **Implement per-agent identity binding** (Phase 2):
   - Assign mTLS certificate to each financial tool (account_lookup, transfer_funds, recent_transactions, etc.)
   - Establish inter-agent communication security with encrypted channels and message signing

2. **Create policy-gated dispatch matrix** (Phase 2):
   - Map user roles to authorized tool invocations (e.g., customer can call recent_transactions but not transfer_funds without 2FA)
   - Enforce at dispatch boundary

3. **Implement rogue agent detection** (Phase 2):
   - Baseline behavior analysis (tool call frequency, latency, error rates)
   - Alert on 2-sigma deviation

4. **Principal context propagation** (Phase 2):
   - Prevent identity spoofing across agent boundaries

### Acceptance
- Phase 2 implementation deferred to Week 9+ pending Phase 1 completion
- Per-agent authentication implemented with mTLS certificate rotation every 90 days (Phase 2)
- Inter-agent communication encrypted with TLS 1.3 on 100% of agent-to-agent calls (Phase 2)
- Policy-gated dispatch enforced with zero unauthorized tool invocations in testing (Phase 2)
- Rogue agent detection baseline established with zero false positives during 1-week baseline period (Phase 2)

### Avoid
- Do NOT implement in Phase 1; depends on Phase 1 CVE remediation completion
- Do NOT skip multi-agent trust once Phase 1 complete

### Compliance
OWASP Agentic AI T3 (Privilege Compromise)

---

## RAI-PS-28, RAI-GOV-44, RAI-VR-07 — Scanner-Detected Gaps (covered above)

These deterministic scannerfindings are addressed in the sections above:
- **RAI-PS-28** (gateway-unauthenticated-endpoint): Addressed in RAI-PS-01 (authentication middleware)
- **RAI-GOV-44** (tool-without-principal-context): Addressed in RAI-PS-01 (principal_id parameters)
- **RAI-VR-07** (llm-call-without-timeout): Addressed in RAI-CON-09 (timeout enforcement)

---

Excluded (not code-fixable): Multi-agent system architectural decisions (RAI-GOV-21, Phase 2 deferral), infrastructure-level monitoring configuration (CloudWatch Alarms deployment, SIEM integration setup), organizational security policy documentation (Responsible AI Policy authoring, incident response playbook writing), vendor contract negotiations (LangSmith Enterprise SLA, HSM provisioning), and key rotation operations (90-day JWT key rotation, manual KMS key management).