# GymBook Threat Model

Method: data flow diagram (DFD) with trust boundaries, then STRIDE applied per element, then misuse/abuse cases derived from the use cases.

## 1. Use cases

| ID | Actor | Use case |
|----|-------|----------|
| UC1 | Visitor | View timetable |
| UC2 | Visitor | Register as member |
| UC3 | All users | Log in / log out |
| UC4 | Member | Book a class |
| UC5 | Member | Cancel own booking / view own bookings |
| UC6 | All users | Update profile, change password, delete account |
| UC7 | Trainer | Create / edit / delete own classes |
| UC8 | Trainer | View attendees of own classes |
| UC9 | Admin | Manage any class |
| UC10 | Admin | Create users, change roles, (de)activate, unlock, delete users |
| UC11 | Admin | Review audit log |

## 2. Data flow diagram (level 1)

```mermaid
flowchart LR
  subgraph Internet["Untrusted zone: Internet"]
    V[Visitor]
    M[Member]
    T[Trainer]
    A[Admin]
  end
  subgraph Server["Trusted zone: application server"]
    P1((1 Auth & session))
    P2((2 Class management))
    P3((3 Booking))
    P4((4 Admin / user mgmt))
    P5((5 Audit logger))
  end
  subgraph Data["Data store zone"]
    D1[(Users)]
    D2[(Classes)]
    D3[(Bookings)]
    D4[(Audit log)]
  end
  V & M & T & A -- "HTTPS: credentials, session cookie, CSRF token" --> P1
  M -- "book/cancel requests" --> P3
  T & A -- "class CRUD" --> P2
  A -- "user CRUD, role changes" --> P4
  P1 <--> D1
  P2 <--> D2
  P3 <--> D3
  P3 --> D2
  P4 <--> D1
  P1 & P2 & P3 & P4 --> P5 --> D4
```

Trust boundaries: (1) browser → application (all input is untrusted), (2) application → database (only parameterised queries cross it).

## 3. STRIDE analysis

| Threat | Element | Example attack | Mitigation | Test |
|--------|---------|----------------|------------|------|
| **S**poofing | P1 Auth | Credential stuffing / brute force | Lockout after 5 failures, IP rate limit, strong password policy, scrypt | `test_account_lockout…`, `test_login_rate_limited` |
| **S**poofing | Session | Session fixation / hijack | Session cleared and regenerated on login, HttpOnly, SameSite, Secure/`__Host-`, idle and absolute timeout | `test_session_fixation_prevented`, `test_idle_timeout` |
| **T**ampering | P2/P3 | Changing IDs in URLs to edit others' data (IDOR) | Object-level ownership checks | `test_member_cannot_cancel_another…`, `test_trainer_cannot_edit…` |
| **T**ampering | All forms | Cross-site request forgery | Synchroniser CSRF token, POST-only state changes | `test_csrf_*` |
| **T**ampering | D1–D3 | SQL injection | Parameterised SQL, validation, CHECK constraints | `test_sql_injection_*` |
| **R**epudiation | All | User denies cancelling or deleting | Audit log with user, action, IP and time; no FK so it survives user deletion | `test_security_events_audited` |
| **I**nformation disclosure | P1 | Account enumeration | Generic errors, dummy hash for timing | `test_login_generic_error…` |
| **I**nformation disclosure | Errors | Stack traces | Custom error handlers, debug off | `test_404_does_not_leak…` |
| **I**nformation disclosure | Views | Stored/reflected XSS stealing data | Auto-escaping, strict CSP, no JS | `test_stored_xss_escaped` |
| **D**enial of service | P1/P3 | Flooding login or large payloads | Rate limiting, 64 KB body limit | `test_oversized_request_rejected` |
| **E**levation of privilege | P1 | Registering with `role=admin` | Role fixed server-side | `test_register_ignores_role…` |
| **E**levation of privilege | P4 | Member hitting admin URLs | `roles_required` RBAC on every route | `test_member_cannot_access_admin…` |
| **E**levation of privilege | Session | Demoted user keeps old session | `session_version` revocation | `test_admin_role_change_takes_effect…` |

## 4. Misuse and abuse cases

| ID | Misuser | Misuse case | Threatens | Mitigated by |
|----|---------|-------------|-----------|--------------|
| MC1 | External attacker | Guesses passwords for a member account | UC3 | Lockout, rate limit, password policy |
| MC2 | Malicious member | Cancels another member's booking by changing the booking ID | UC5 | Ownership check → 403 + audit |
| MC3 | Malicious member | Sends a forged registration with `role=admin` | UC2 | Server-assigned role |
| MC4 | Malicious trainer | Edits or deletes a rival trainer's class | UC7 | Ownership check |
| MC5 | Attacker site | Tricks a logged-in admin into deleting users (CSRF) | UC10 | CSRF token, SameSite cookie |
| MC6 | Malicious trainer | Puts `<script>` in a class description to steal sessions | UC1/UC7 | Auto-escaping, CSP, HttpOnly cookie |
| MC7 | Abusive member | Scripts concurrent requests to overbook a full class | UC4 | `BEGIN IMMEDIATE` transaction + UNIQUE constraint |
| MC8 | Former staff | Keeps using a session after being deactivated | UC10 | `session_version` + `is_active` check per request |
| MC9 | Attacker | Phishing link `?next=//evil.site` after login | UC3 | `safe_next_url` allows relative paths only |
