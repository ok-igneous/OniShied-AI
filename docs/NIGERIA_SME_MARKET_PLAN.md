# Nigeria SME Product and Go-to-Market Plan

**Status:** Strategic proposal and validation plan; not a claim of implemented or production-ready capabilities.  
**Product:** OniShield AI  
**Initial geography:** Nigeria  
**Beachhead customer:** Small and medium-sized businesses (SMEs)  
**Protection scope:** Endpoints and wider business infrastructure  
**Related contracts:** [Product Vision](PRODUCT_VISION.md), [System Architecture](SYSTEM_ARCHITECTURE.md), [Security Model](SECURITY_MODEL.md), [Development Roadmap](DEVELOPMENT_ROADMAP.md), [Feature Catalogue](FEATURE_CATALOG.md), [Autopilot Contract](AUTOPILOT_CONTRACT.md), [Backup and Recovery](BACKUP_AND_RECOVERY.md), [Implementation Status](IMPLEMENTATION_STATUS.md).

---

## 1. Executive decision

OniShield AI will be developed as a standalone, hybrid cybersecurity platform. Its initial commercial beachhead is Nigerian SMEs that depend on computers, business applications, networks, email and digital records but cannot justify a full in-house cybersecurity team.

The product scope includes both:

1. **Device and endpoint security:** Windows/Linux computers and supported servers, with mobile-device capabilities added only when technically supported.
2. **Business infrastructure security:** networks, identities and accounts, email systems, applications, cloud services, business data, backups and recovery workflows.

OniShield is not positioned as another antivirus product or as a chatbot that gives generic security advice. Its intended value is an affordable, understandable security operations capability: collect authorized telemetry, detect and prioritise risks, investigate evidence, guide remediation, enforce approved response policies and help the business recover.

This is a strategic direction. Each capability remains subject to the implementation and verification status in [Implementation Status](IMPLEMENTATION_STATUS.md).

## 2. Customer problem and value proposition

### Customer problem hypotheses

The initial customer-discovery hypothesis is that many SMEs:

- Have no dedicated security operations or incident response team.
- Use a mixture of old and new computers, routers, email accounts and business applications.
- Cannot continuously review security alerts or vulnerability reports.
- Have inconsistent employee access and offboarding processes.
- Have backups that may not have been tested through an actual restore.
- Need to understand the business impact and cost of a security issue before deciding what to do.
- Have limited or intermittent electricity and internet connectivity.

These are hypotheses to validate through interviews and pilots, not universal claims about Nigerian businesses.

### Value proposition

OniShield should help an SME:

- See which devices and business assets are enrolled and reporting.
- Understand important security risks in plain language.
- Prioritise fixes by business impact, exploitability, exposure and asset criticality.
- Reduce repetitive monitoring and investigation work.
- Apply only authorised, proportionate and auditable response actions.
- Track remediation and recovery readiness.
- Produce understandable security and incident reports.
- Escalate complex incidents to a qualified human specialist.

The product must report coverage gaps honestly. An unmonitored device, disconnected agent or unsupported service must never be represented as protected.

## 3. Initial customer segments

Start with a narrow pilot cohort instead of attempting to serve every industry at once.

| Segment | Likely assets and workflows | Initial security concerns |
|---|---|---|
| Retail shops and supermarkets | POS terminals, office PCs, routers, inventory systems, staff accounts | Payment fraud, malware, account compromise, data loss |
| Pharmacies | POS, stock systems, office PCs, customer/prescription records where applicable | Data confidentiality, ransomware, access control |
| Private schools | Admin PCs, staff accounts, school systems, local networks | Student/staff data, phishing, shared-device exposure |
| Professional and accounting offices | Workstations, email, financial files, cloud services | Business email compromise, credential theft, ransomware |
| Clinics and small healthcare providers | Workstations, networks, practice systems and sensitive records | Privacy, access control, availability and recovery |

**Pilot selection rule:** choose one or two segments based on access to willing pilot customers, urgency of the problem, ability to deploy supported telemetry, and willingness to pay. Do not build industry-specific integrations before interviews demonstrate that they are necessary.

## 4. Product capability map

The platform is organised into the following customer-facing capabilities. The list describes the target product, not current implementation status.

### 4.1 Security Command Centre

- Organisation security posture and coverage.
- Registered assets and agent health.
- Prioritised findings and open incidents.
- Vulnerability and patch posture.
- Identity and account risks.
- Backup and recovery status.
- Approval queue and response history.
- Clear last-seen timestamps and monitoring gaps.

The primary dashboard question is: **What is at risk, what evidence supports that assessment, and what should the business do next?**

### 4.2 Endpoint and device security

- Authorised device enrollment and inventory.
- Windows and Linux endpoint monitoring, subject to tested OS support.
- Process, service, authentication and relevant system-event collection.
- Malware and suspicious-behaviour detection using validated engines/rules.
- Software inventory and vulnerability visibility.
- Agent health, tamper signals and secure update status.
- USB/removable-media visibility where supported.
- Narrow, policy-controlled containment actions in later releases.

A production endpoint protection claim requires a real, securely updated agent and a documented test matrix. A dashboard or periodic scan alone is not EDR.

### 4.3 Network security

- Asset and network-device inventory.
- Router/firewall configuration and health integrations where supported.
- Intrusion detection and suspicious-connection monitoring.
- DNS and exposed-service risk signals.
- Rogue or unknown device visibility where technically feasible.
- Branch/network status and clear visibility of blind spots.

Network monitoring must be deployed only on networks the customer owns or is explicitly authorised to administer. Scanning and active tests require a documented scope and approval.

### 4.4 Identity, account and access security

- Organisation users, roles and membership.
- Privileged account inventory and review.
- MFA posture and suspicious sign-in integrations.
- Employee onboarding/offboarding checklists.
- Session and access revocation through supported integrations.
- Least-privilege and access-review recommendations.

Do not collect or store third-party account passwords. Use scoped OAuth or service credentials where available, with encryption, rotation and revocation.

### 4.5 Email and phishing security

- SPF, DKIM and DMARC posture checks.
- Suspicious sender/domain and URL analysis.
- Phishing report workflow.
- Attachment analysis through safe, isolated integrations.
- Business email compromise guidance.
- Employee awareness and training.

Email inspection requires explicit integration permissions and clear data-processing disclosure. Do not imply that OniShield can inspect every mailbox without a configured integration.

### 4.6 Vulnerability and configuration management

- Software and asset inventory.
- CVE matching and exposure context.
- Missing patch and unsupported-software visibility.
- Misconfiguration checks.
- Risk-based remediation queues.
- Remediation owner, due date and verification.
- Repeat assessments and trend reports.

Prioritisation must consider severity, exploitability, internet exposure, asset criticality and compensating controls; CVSS alone is insufficient.

### 4.7 Data protection, backup and recovery

- Backup integration and job-health monitoring.
- Encryption and access-control posture.
- Backup integrity checks.
- Isolated restore testing.
- RPO/RTO objectives measured in drills.
- Recovery plans and approval records.
- Ransomware-aware recovery guidance.

Backup completion is not proof of recoverability. Only a successful, documented restore test supports a recovery-readiness claim. Follow [Backup and Recovery](BACKUP_AND_RECOVERY.md).

### 4.8 AI security assistant and investigation

- Evidence-linked incident summaries.
- Correlation across authorised telemetry.
- Facts, hypotheses, unknowns and confidence kept distinct.
- Plain-language business impact.
- Prioritised remediation recommendations.
- Investigation report generation.
- AI usage metering and provider routing.

AI investigation is advisory and read-only by default. Retrieved logs, files, URLs and threat feeds are untrusted data. Model output cannot grant permissions or authorise execution.

### 4.9 Incident and response management

- Incident lifecycle and ownership.
- Timeline and evidence references.
- Affected asset/account mapping.
- Containment and remediation checklist.
- Approval and escalation workflow.
- Response verification and closure.
- Exportable incident report.

### 4.10 Employee security awareness

- Security policy acknowledgement.
- Training modules and quizzes.
- Phishing awareness exercises only with approved scope.
- Completion and risk-trend reporting.
- Employee-friendly remediation instructions.

### 4.11 Governance and compliance support

- Asset and risk registers.
- Security policies and acknowledgements.
- Incident and access records.
- Audit evidence and export.
- Retention and deletion workflows.
- Data-protection assessment support.

OniShield may help customers organise evidence and controls. It must not claim automatic NDPA compliance, certification, legal advice or regulatory approval.

## 5. Architecture direction

Use the existing [System Architecture](SYSTEM_ARCHITECTURE.md) and [Security Model](SECURITY_MODEL.md) as normative technical references. This section maps the SME product to those contracts; it does not replace them.

### 5.1 Three logical planes

**Cloud control plane**
- Tenant and organisation administration.
- Identity, membership and role enforcement.
- Device enrollment and connector identity.
- Policy distribution and versioning.
- Subscription, entitlement and usage metering.
- Central event/finding/incident coordination.
- Audit, reporting and integrations.

**Local/customer-controlled security plane**
- Endpoint agents and authorised data connectors.
- Local event buffering and retry.
- Local detection that does not require continuous cloud access where supported.
- Customer network gateway integrations.
- Narrow response adapters with least privilege.
- Secure update, rollback and revocation handling.

**AI intelligence plane**
- Tenant-authorised evidence retrieval.
- Investigation orchestration and structured outputs.
- Model/provider routing and usage accounting.
- Evidence-grounded explanations and reports.
- No direct authority to execute actions.

The planes communicate through authenticated, versioned interfaces. Cloud connectivity loss must not disable local collection and supported local detection. Stale or revoked high-risk policies must not be executed offline.

### 5.2 Proposed technology boundaries

- Web operations console: React and TypeScript.
- API/control plane: Node.js, Fastify and TypeScript with Zod validation.
- Persistence: PostgreSQL, using tenant-scoped access and tested row-level controls where appropriate.
- Queue/cache: Redis or another selected queue technology after an ADR and workload test.
- Endpoint agent: evaluate Rust for Windows/Linux collectors and typed response adapters; do not treat the language choice as proof of agent capability.
- Detection: deterministic rules and validated integrations such as Sigma-compatible rules, YARA and Suricata where appropriate.
- AI: provider-independent gateway with task routing, structured output validation and budgets.
- Deployment: hybrid cloud plus customer-controlled components.

Reuse proven security engines rather than reimplementing mature malware, network or vulnerability engines without a strong reason. Record each dependency, license, update path and operational boundary.

### 5.3 Data domains

The following are logical domains; map them to the repository's existing database conventions before adding migrations:

- Core: users, organisations, memberships and entitlements.
- Assets: devices, servers, networks, applications and ownership.
- Telemetry: source events, provenance, event versions and retention.
- Detection: rules, findings, evidence links and dispositions.
- Incidents: investigations, timelines and affected assets.
- Response: typed action intents, policy decisions, approvals and outcomes.
- Intelligence: indicators, sources, model/provider metadata and investigation artifacts.
- Identity: access policies and integration references.
- Recovery: backup metadata, restore tests and recovery objectives.
- Governance: policies, audit records and compliance evidence.
- Billing: subscriptions, endpoint entitlements, AI allowances and credit ledger.
- Integrations: scoped credentials, permissions, sync state and revocation.

Do not create a new schema or migration solely to match this list. First inspect the current schema, existing migrations, tenant model and repository conventions.

### 5.4 Tenant and platform trust boundaries

- Every customer-owned record and background job must be tenant-scoped.
- Cross-tenant access tests are release blockers.
- Tenant data and customer-specific behavioural baselines remain isolated.
- Customer secrets must not be used as general AI training data.
- Integration credentials must be scoped, encrypted, rotated and revocable.
- Audit history must capture actor, tenant, target, evidence, policy version, approval and result.
- Platform operators must not have routine unrestricted access to customer content.

### 5.5 Offline-first Nigerian operating conditions

Design for intermittent power and internet without claiming that all functions can operate offline:

- Local event queue with bounded storage and encryption.
- Retry with backoff, idempotency and dead-letter handling.
- Last-seen and telemetry-gap indicators.
- Local detection for explicitly supported rules.
- Policy expiry and revocation checks.
- No unapproved high-impact action while disconnected.
- Low-bandwidth telemetry and configurable retention.
- Agent resource use measured on representative, lower-spec PCs.

Offline support is a design requirement to validate in pilots, not an assumption that cloud AI, email integrations or all threat intelligence will remain available offline.

## 6. AI, automation and human approval

The product must keep four capabilities distinct:

1. **Deterministic detection:** signatures, rules, validated heuristics and policy checks.
2. **AI investigation:** evidence summarisation, correlation assistance, uncertainty and recommendations.
3. **Organisation-specific baselines:** tenant-local patterns with explicit data governance and evaluation.
4. **Threat-intelligence improvement:** validated external intelligence and controlled rule lifecycle.

AI is not the detection source of truth and cannot train itself directly into production rules.

### Response authority

Follow [Autopilot Contract](AUTOPILOT_CONTRACT.md):

- Autopilot defaults OFF and requires explicit tenant opt-in.
- Observe mode executes nothing.
- Tier 0 is read-only.
- Tier 1 automation is restricted to individually reviewed, reversible actions and explicit allowlists.
- Tier 2 disruptive actions always require human approval.
- Tier 3 destructive/irreversible actions remain excluded from the initial product.
- The initiating actor and approver must be separate for critical operations where policy requires separation of duties.
- Emergency pause, audit, target identity, current policy, idempotency and outcome verification are mandatory.
- Any unavailable or ambiguous safety dependency fails closed.

Never give a model arbitrary shell access or let model confidence substitute for evidence, policy or approval.

## 7. Commercial model and pricing hypotheses

All prices below are **proposed validation hypotheses in Nigerian naira**, not approved public prices or evidence of viable unit economics. Validate willingness to pay and direct cost per protected endpoint before launch.

| Proposed tier | Monthly hypothesis | Included endpoint allowance | Intended customer |
|---|---:|---:|---|
| Essential | ₦5,000 | Up to 5 | Microbusiness |
| Professional | ₦15,000 | Up to 15 | Growing SME |
| Business | ₦35,000 | Up to 40 | Larger SME / multi-team |
| Enterprise | Custom | Negotiated | Larger or regulated organisation |

### Proposed packaging

**Essential**
- Device inventory and health.
- Basic supported endpoint telemetry.
- Baseline security checks.
- Basic vulnerability visibility.
- Monthly security report.
- Small included AI allowance.

**Professional**
- Essential features.
- More advanced detection and incident workflows as implemented.
- AI-assisted investigation allowance.
- Remediation tracking.
- Policy and approval workflows.
- Expanded reports.

**Business**
- Professional features.
- Multiple teams/branches.
- Supported network and identity integrations.
- Backup-health integrations.
- Expanded retention and AI allowance.
- Advanced audit/reporting.

**Enterprise**
- Negotiated endpoint capacity and retention.
- Dedicated or hybrid deployment options.
- Advanced integrations and support.
- Optional BYOK.
- Separately scoped managed security services.

### Pricing guardrails

- Do not sell unlimited AI analysis, raw telemetry retention or human incident response at a flat low price.
- Meter expensive AI operations and provide included allowance plus separately purchased credits.
- Keep routine deterministic collection and detection predictable.
- Price additional endpoints, branches, extended retention, backup storage and specialist response transparently.
- Show customers what consumes AI credits.
- Calculate gross margin after cloud, storage, telemetry, provider, support and payment costs.
- Do not imply that a low-priced tier includes 24/7 human SOC monitoring.

### Revenue streams

1. Monthly and annual subscriptions.
2. Additional endpoint and branch capacity.
3. AI credit top-ups.
4. Extended telemetry retention and storage.
5. Backup/recovery integrations or capacity.
6. One-time security assessments and onboarding.
7. Employee security training.
8. Separately contracted incident response and managed security services.

Paystack is a proposed Nigerian payment integration, subject to implementation, reconciliation and webhook security.

## 8. Go-to-market and pilot plan

### Initial pilot

Recruit 10–20 willing businesses only after the controlled demonstrator and consent/security documentation are ready. This is a pilot target, not a current customer count.

- Select one or two verticals.
- Record baseline device, network, account and backup posture.
- Agree exact assets and data sources in scope.
- Obtain written authorisation for monitoring and any testing.
- Deploy only supported agents/connectors.
- Explain what is and is not monitored.
- Review findings with the business owner.
- Measure remediation, false positives and operational effort.
- Collect willingness-to-pay feedback before setting public pricing.

### Distribution

Use NesMage Tech Solutions as an initial installation, onboarding, training and support channel. Potential offerings include subscription setup, security assessment, device onboarding, router/network configuration and separately contracted incident assistance.

OniShield remains independent of OniVend. Optional integrations with VendMage, OniRep, OniKeep or Oni247 must be opt-in, least-privileged, documented and tenant-safe. OniShield must remain useful to customers who do not use OniVend.

### Customer discovery questions

- What was the last security incident or near miss?
- Which systems would stop the business from operating if unavailable?
- How many computers, servers, routers, branches and business accounts are in use?
- Who manages updates, employee access and backups today?
- Has a backup ever been restored and tested?
- Who can approve isolating a computer or disabling an account?
- What level of monitoring is acceptable to employees and management?
- What monthly budget is realistic?
- Would the customer pay for software only, onboarding, or managed response?

Do not infer willingness to pay from compliments or free-trial signups. Seek paid pilots or explicit purchase commitments.

## 9. Implementation sequence and 90-day planning view

The existing [Development Roadmap](DEVELOPMENT_ROADMAP.md) and [Implementation Status](IMPLEMENTATION_STATUS.md) remain authoritative for engineering sequencing and verification. This planning view does not replace their release gates or authorise skipping existing work.

### Workstream A — Foundation and proof

- Confirm target customer and first telemetry source.
- Reconcile this strategy with existing product and security contracts.
- Verify current backend, database migrations, tenant controls and CI.
- Build a reproducible synthetic event-to-finding demonstrator.
- Preserve the current default-off Autopilot boundary.

**Exit:** successful, repeatable tests for ingestion, tenant isolation, deterministic detection and evidence lineage.

### Workstream B — Endpoint and asset visibility

- Choose one Windows or Linux telemetry source first.
- Define agent identity, enrollment, revocation and secure update.
- Add device inventory and heartbeat.
- Test offline buffering, replay and resource use.
- Add a second OS only after the first is validated.

**Exit:** documented OS support and reproducible endpoint telemetry in a disposable lab. Do not claim EDR until the detection and response controls are tested.

### Workstream C — Investigation and SME usability

- Evidence-linked, read-only AI investigation.
- Plain-language risk and remediation.
- Incident timeline and owner assignment.
- Customer-friendly coverage and limitation reporting.
- AI usage metering and cost limits.

**Exit:** pilot reviewers can understand an alert, inspect its evidence and follow a safe remediation plan.

### Workstream D — Controlled response and recovery

- Policy simulator and dry-run.
- Typed, allowlisted response actions.
- Independent approval workflow for Tier 2.
- Audit, verification and rollback.
- Backup integration, isolated restore and measured recovery objectives.

**Exit:** independent tests demonstrate fail-closed behavior, approval separation, audit integrity and restore success. Production automation remains disabled until the relevant security review passes.

### Workstream E — Commercial pilot

- Customer consent and onboarding.
- Endpoint entitlement and billing.
- Support and escalation process.
- Pilot reports and outcome measurement.
- Pricing and gross-margin review.

**Exit:** evidence of customer value, support cost, reliable operation and willingness to pay. Calendar completion alone is not an exit criterion.

### Suggested 90-day planning allocation

| Window | Focus | Planning output |
|---|---|---|
| Days 1–15 | Scope, architecture reconciliation, CI and test environment | Verified foundation plan |
| Days 16–35 | One endpoint telemetry path and asset inventory | Lab endpoint telemetry |
| Days 36–55 | Deterministic detections and incident evidence | Repeatable detection demo |
| Days 56–75 | Read-only AI investigation and SME workflow | Evidence-grounded analyst workflow |
| Days 76–90 | Policy simulation, controlled pilot preparation | Pilot readiness assessment |

These windows are planning estimates. The project advances only when technical exit gates pass; a production EDR or autonomous response product is not promised in 90 days.

## 10. Success metrics

Measure security and business outcomes, not dashboard activity alone.

| Metric | Definition |
|---|---|
| Endpoint coverage | Enrolled supported devices reporting within the defined window |
| Telemetry freshness | Age of last valid event/heartbeat |
| Detection precision | Validated true detections divided by reviewed detections |
| False-positive rate | Benign findings incorrectly escalated |
| MTTD | Mean time to detect in controlled or measured incidents |
| MTTR | Mean time to contain/respond, with scope stated |
| Remediation completion | Findings verified as fixed within target |
| Restore success | Successful documented restore drills |
| RPO/RTO | Measured recovery point and recovery time in drills |
| AI cost per tenant | Provider and orchestration cost by customer |
| Gross margin | Revenue less direct delivery costs |
| Pilot conversion | Paid customers divided by completed pilots |
| Retention | Renewal and churn by cohort |

Pilot targets must be set after establishing a baseline. Do not invent performance figures or publish targets as achieved results.

## 11. Operating and regulatory considerations

- Apply the Nigeria Data Protection Act 2023 and applicable NDPC guidance when processing personal data; obtain qualified legal advice for product-specific obligations.
- Define controller/processor roles, lawful basis, notices, purpose limitation, minimisation, retention, data-subject handling and breach processes.
- Disclose endpoint and employee monitoring to customers and affected users as required.
- Do not collect personal content merely because a technical agent can access it.
- Document hosting locations, subprocessors, cross-border transfers and customer data export/deletion.
- Provide an incident escalation path and clearly define what is software guidance versus contracted professional response.
- Maintain secure development, vulnerability disclosure and supply-chain controls.

This document is not legal advice or a compliance certification.

## 12. Commercial and technical risks

| Risk | Required mitigation |
|---|---|
| SME price sensitivity | Validate paid demand; tier by endpoints, usage and support |
| High telemetry/cloud cost | Sampling where safe, event filtering, retention limits and cost observability |
| AI cost escalation | Included allowance, task routing, budgets and credit ledger |
| Intermittent internet/power | Local queues, offline status, bounded local detection and safe policy expiry |
| False positives disrupt business | Deterministic evidence, dry-run, approvals and rollback |
| Agent becomes privileged attack path | Signed updates, least privilege, revocation, tamper monitoring and secure recovery |
| Cross-tenant data exposure | Tenant-scoped authorization, database controls and adversarial isolation tests |
| Unsupported devices/services | Explicit coverage matrix and visible monitoring gaps |
| Customer expects a full SOC | Clear tier definitions and separately contracted human response |
| Premature feature breadth | Narrow pilot segment and dependency-based roadmap |

## 13. Explicit non-goals and claims discipline

For the initial SME release:

- Do not promise complete protection or zero incidents.
- Do not claim every device, phone, router, cloud service or mailbox is covered.
- Do not claim production EDR before agent and detection validation.
- Do not claim 24/7 human monitoring unless a real service operation exists.
- Do not claim NDPA certification or automatic compliance.
- Do not allow unrestricted AI shell access or destructive actions.
- Do not promise backup recovery without successful restore evidence.
- Do not build a broad customer threat-sharing network before privacy, poisoning and validation controls are mature.
- Do not make OniShield dependent on OniVend.

Every feature must be labelled Planned, In Progress, Implemented, Tested, Pilot or Production-ready according to evidence in [Implementation Status](IMPLEMENTATION_STATUS.md).

## 14. Decisions and open questions

### Decisions established by this strategy

- Nigeria is the initial geographic market.
- SMEs are the initial commercial beachhead.
- Product scope covers endpoints and wider business infrastructure.
- OniShield is standalone; OniVend integrations are optional.
- Hybrid cloud/local operation is the target.
- Windows and Linux are the initial desktop endpoint targets.
- AI is advisory; deterministic policy controls execution.
- Autopilot remains opt-in and OFF by default.
- Tier 2 requires human approval; Tier 3 remains excluded from the initial product.
- Subscription includes a defined AI allowance; additional credits are separately purchasable.
- The proposed ₦5,000 / ₦15,000 / ₦35,000 tiers are pricing hypotheses requiring validation.

### Open decisions requiring evidence or ADRs

- First pilot vertical and exact design partners.
- First supported endpoint OS and telemetry source.
- Exact agent packaging, language and update mechanism.
- Queue/event transport and retention architecture.
- Cloud hosting and data-residency choices.
- Supported email, identity, network and backup integrations.
- Per-endpoint direct cost and final subscription prices.
- Human escalation provider, hours, scope and service-level commitments.
- Legal review of monitoring notices, data processing and customer contracts.

---

**Owner:** OniShield product and engineering leadership  
**Review cadence:** At each roadmap phase gate and after pilot evidence  
**Document rule:** Product strategy never overrides the normative security contracts or implementation status. When this document conflicts with a security contract, the stricter security contract prevails.
