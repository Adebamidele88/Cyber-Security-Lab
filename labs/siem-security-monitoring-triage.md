# SIEM-Driven Security Monitoring & Alert Triage

**Category:** Security Monitoring / SIEM / Log Analysis
**Tools used:** Elastic Stack (Kibana Discover, Lens, Dashboards), KQL, Windows Event Logs, Linux auth logs
**Skills demonstrated:** Log correlation, visualization building, alert triage, environment-aware risk assessment, distinguishing policy violations from operational noise

---

## 1. Scenario

This exercise simulates the day-to-day work of a SOC analyst reviewing a pre-built "SOC-Alerts" dashboard in Kibana for a fictional organization, with a defined security posture:

- All infrastructure has moved to the cloud; only **4 individuals hold high-privilege access**
- Endpoints are hardened to **CIS benchmarks**
- Application whitelisting exists, but only to a limited extent
- A **Privileged Access Workstation (PAW)** has been stood up, and policy requires **all administrative activity** to be performed from it
- The built-in `root` account on Linux hosts is **not in regular use**; it is blocked from remote login following a prior audit finding, and privilege escalation is required to go through `sudo` instead
- Service accounts follow a strict naming convention (`-svc` suffix), use long, complex passwords, and are scoped to perform **one specific, narrow task** — typically running a local service

The objective was to review several pre-built visualizations across Windows and Linux log sources, interpret the data in light of this documented security posture, and for each finding, make a defensible triage decision: **Nothing suspicious**, **Consult with IT Operations**, or **Escalate to a Tier 2/3 analyst**.

---

## 2. Environment & Data Sources

- **Elastic Stack** (Kibana 8.x), with a `windows*` index pattern (Windows Security event logs, winlogbeat) and a `linux-*` index pattern (Linux auth logs)
- Pre-built **"SOC-Alerts"** dashboard containing several panels, extended during the exercise with additional Lens visualizations and KQL queries
- Windows Event IDs used throughout: `4624` (successful logon), `4625` (failed logon), `4732`/`4733` (member added/removed from a security-enabled local group)

---

## 3. Methodology

Rather than treating every anomaly identically, the core discipline of this exercise was **weighing each finding against the organization's documented policies** before deciding how to respond. The same raw signal (e.g., "an Administrator account authenticated from an unexpected host") can call for different responses depending on context — whether a benign, checkable explanation plausibly exists, or whether the activity violates a stated control with no legitimate interpretation available.

**The triage framework applied throughout:**

| Response | When it applies |
|---|---|
| **Nothing suspicious** | The pattern matches expected, routine behavior with no policy tension |
| **Consult with IT Operations** | A plausible operational explanation exists and is quickly checkable (a known admin task, a documented service function, infrastructure IT Ops would recognize) |
| **Escalate to Tier 2/3 analyst** | The activity has **no legitimate interpretation** given the organization's stated policies — the control itself defines the activity as something that should never happen |

---

## 4. Findings

### 4.1 Failed logon attempts — all users

**Query:** `event.code:4625`, grouped by username, source host, and logon type

Reviewing the broad set of failed logons surfaced several accounts worth a closer look: a Privileged Access Workstation generating failed network logons against a domain controller, a case-duplicated `Administrator`/`administrator` entry (a data-quality artifact from case-sensitive field aggregation, not a real duplicate account), and a SQL service account (`sql-svc1`) failing authentication against the organization's PKI/Certificate Authority server.

**Triage decision: Consult with IT Operations.**

Given that PAW is the *mandated* channel for all administrative activity, PAW-to-DC traffic is expected in volume — the failures alone, with only 4 named privileged users to check against, are quickly resolvable by asking those individuals directly. Similarly, before treating `sql-svc1`'s activity as confirmed malicious, IT Operations could plausibly explain a documented integration or scheduled task — the environment's "strict one-task scoping" policy for service accounts made this worth a clarifying question rather than an immediate escalation at the failed-logon stage alone (see 4.3 for the escalation that followed once the picture became clearer).

### 4.2 Failed logon attempts — disabled account

**Query:** `event.code:4625 AND winlog.event_data.SubStatus:0xC0000072`

A single failed logon attempt against a **disabled** local account (`anni`) was identified on a standard workstation.

**Triage decision: Escalate to a Tier 2/3 analyst.**

Unlike the broader failed-logon set, a disabled account has **no legitimate reason to be targeted by anyone** — by definition, nobody is supposed to be using it. This finding has no benign interpretation IT Operations could supply; it's consistent with a departed or disabled user attempting to regain access using old credentials, or a credential-reuse/enumeration attempt, and warrants deeper investigation regardless of the low volume (a single attempt).

### 4.3 Service account anomaly — `sql-svc1` RDP to PKI server

**Query:** `event.code: (4624 OR 4625) AND winlog.logon.type:RemoteInteractive`

Extending the investigation from 4.1, filtering specifically for **RemoteInteractive (RDP, Logon Type 10)** activity surfaced `sql-svc1` connecting to the organization's **PKI/Certificate Authority** server from an unrecognized source IP, on two separate occasions.

**Triage decision: Escalate to a Tier 2/3 analyst.**

This directly violates the organization's own stated principle that service accounts perform one narrow, local task. A SQL service account has no legitimate reason to establish an interactive RDP session anywhere, let alone to the Certificate Authority — one of the highest-value targets in any Windows environment, since control over a CA allows an attacker to mint trusted certificates and impersonate any identity in the organization. This pattern is consistent with **credential theft followed by lateral movement**, a well-documented post-compromise technique, and does not have a benign reading that fits the stated service-account policy.

### 4.4 Administrator group membership changes

**Query:** `event.code: (4732 OR 4733) AND group.name:administrators`

Reviewing who had been added to or removed from local `Administrators` groups across hosts showed a mostly routine pattern — the well-known **Domain Admins** group (identifiable by the universal SID suffix `-512`) being nested into local Administrators on several hosts, a standard default AD configuration. One entry stood out: the action was performed by the **`root`** account.

**Triage decision: Consult with IT Operations.**

While `root` performing this action is worth noting given the documented policy that root should not be in active use, the *target* of the action (Domain Admins → Administrators) matched a routine, expected configuration pattern seen across every other row in the dataset. Rather than treating the actor alone as sufficient grounds for escalation, this was judged better suited to a clarifying conversation with IT Operations — confirming whether this reflects an actual root account action, a logging/parsing artifact, or an automated configuration management process that logs under the root identity.

### 4.5 Administrator logons not from PAW

**Query:** `event.code:4624 AND winlog.event_data.LogonType:3 AND user.name:Admin*`

Administrator accounts were observed successfully authenticating (Network logon, Type 3) from at least six distinct internal IP addresses — none definitively confirmed as the designated PAW.

**Triage decision: Consult with IT Operations.**

Network-type (Type 3) logons commonly reflect automated or management-plane activity (PowerShell remoting, administrative share access, scheduled tasks) rather than an interactive session at a rogue machine. Given the organization's infrastructure includes multiple management points that may legitimately need this kind of access, and without a confirmed IP-to-hostname mapping for PAW itself, the more defensible first step was to ask IT Operations to confirm which of these sources represent known, sanctioned infrastructure before escalating a pattern that could plausibly be legitimate, if under-documented, administrative tooling.

### 4.6 Root account — failed remote SSH attempts

**Query:** `event.category:authentication` (Linux auth logs), filtered to `ssh_login` actions for `root`

Six failed SSH login attempts using the `root` account and password authentication were observed from a single external-facing source IP, all unsuccessful.

**Triage decision: Escalate to a Tier 2/3 analyst.**

The organization's policy is unambiguous: `root` is not in regular use, and legitimate administrators escalate privileges via `sudo`, not direct root login. Unlike the Administrator/PAW findings above — where a known set of named individuals or recognizable infrastructure could plausibly explain the activity — there is no equivalent legitimate explanation for *any* root SSH attempt, successful or failed. The repeated, password-based targeting of specifically `root` over SSH is a textbook signature of brute-force or credential-guessing activity, and the organization's own stated policy removes the "maybe this is routine" interpretation entirely. That the control successfully blocked the attempts confirms the technical control is working — it does not change the fact that the activity itself is a meaningful indicator worth deeper investigation (source attribution, checking for similar attempts against other accounts, confirming the source IP isn't an internal/known scanner before treating it as external).

---

## 5. Summary Table

| Finding | Policy context applied | Triage decision |
|---|---|---|
| Broad failed logons (PAW→DC, sql-svc1→PKI, admin accounts) | PAW mandated for all admin work; only 4 privileged users | Consult with IT Operations |
| Disabled account logon attempt | Disabled accounts should have zero legitimate use | Escalate to Tier 2/3 |
| `sql-svc1` RDP to PKI server | Service accounts scoped to one narrow, local task | Escalate to Tier 2/3 |
| `root` added Domain Admins to local Administrators | Root not in active use, but action target was routine | Consult with IT Operations |
| Admin logons from non-PAW sources (Network/Type 3) | PAW-exclusive policy, but Type 3 often reflects automated tooling | Consult with IT Operations |
| Failed remote root SSH attempts | Root blocked from remote; `sudo` required for elevation | Escalate to Tier 2/3 |

---

## 6. Key Takeaways

- **The same category of signal (an unexpected account, an unusual host) does not always warrant the same response.** The deciding factor is whether the organization's own documented policy leaves room for a legitimate explanation. A SID ending in `-512` nested into Administrators is routine Active Directory behavior almost everywhere; the same group-membership *action*, performed by an account (`root`) the organization has explicitly retired from active use, still only justified a clarifying question rather than immediate escalation — the target of the change mattered more than the identity of the actor in that specific case, which is a useful distinction to make explicit rather than assume.
- **Logon type matters as much as the account or host involved.** Distinguishing Network (Type 3) from RemoteInteractive (Type 10) changed the read on two very similar-looking findings — ordinary management-plane traffic versus a service account establishing an actual interactive remote session somewhere it had no business being.
- **Data-quality issues are not security findings, but they do affect accuracy.** The case-sensitive duplication of `Administrator`/`administrator` in a `.keyword` aggregation silently understated the real failed-logon count for that account — worth fixing at the query/dashboard level (e.g., a normalized lowercase runtime field) so reported numbers in any future incident writeup are accurate.
- **"Escalate first, ask questions later" is not the correct default**, even in a security-monitoring context. Over-escalating every anomaly to Tier 2/3 analysts creates alert fatigue and wastes specialized time on findings a five-minute conversation with IT Operations could resolve. The harder, more valuable skill is deciding *which* findings genuinely have no benign explanation — and those are the ones that should move immediately, without waiting on that conversation.

---

## 7. Caveats

This was a guided lab exercise using a pre-built environment and dataset, not a live production investigation. The specific triage decisions here were validated against the exercise's own expected answers and are presented as a record of the reasoning process — in a real environment, several of the "Consult with IT Operations" findings (particularly the admin-logon and root/Domain-Admins cases) would warrant a documented follow-up outcome before being considered closed, which this exercise's scope did not extend to.
