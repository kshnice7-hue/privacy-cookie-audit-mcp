# Privacy Cookie Audit MCP

Audit any site's **trackers, cookies, consent signals, and policy links** — before an analytics tag, ad pixel, or session-replay tool ships without consent or disclosure. Returns a 0–100 score, every issue found in the first response, and a prioritized fix plan your AI agent can act on immediately.

Zero dependencies. No API key. Works as an MCP server, a Claude Code plugin, and a CLI/CI gate.

## Why

- Consent is a paid, regulated territory: Cookiebot and CookieYes start around $10/domain/month, Termly around $10/site/month, GDPR Privacy Monitor from €9/month, ComplianceKit from about $35.64/month — and that is before enterprise privacy suites. This tool covers the audit + inventory layer for free, inside your agent.
- The common failure is silent: an agent or marketer adds Google Analytics, Meta Pixel, or Hotjar; no consent gate, no cookie table, no privacy link. Session-replay tools in particular are a frequent privacy-litigation target when undisclosed.
- AI agents launch sites and paste in third-party scripts now — and guess what the page loads. This tool lets the agent check its own work against the real first response.

## Install

### Claude Code plugin

```
/plugin marketplace add kshnice7-hue/privacy-cookie-audit-mcp
/plugin install privacy-cookie-audit@privacy-cookie-audit-marketplace
```

The bundled skill tells the agent to audit a site whenever it launches one or adds a third-party script, and to re-audit after every tag change.

### MCP server (any client)

```
claude mcp add privacy-cookie-audit -- npx -y privacy-cookie-audit-mcp
```

### CLI / CI gate

```
npx privacy-cookie-audit-mcp https://your-site.com --fail-on=serious
```

Exit code 1 when an issue at or above the threshold is found — drop it into CI so a new ungated pixel fails loudly.

## Tools

| Tool | What it does |
|---|---|
| `audit_privacy_url` | Live first-response audit: 18 tracker signatures (GA, GTM, Meta/TikTok/LinkedIn pixels, Clarity, Hotjar, FullStory, Mixpanel, Amplitude, Segment, Intercom, HubSpot, PostHog...), 9 consent tools (Cookiebot, OneTrust, CookieYes, Osano, iubenda, Termly, Complianz, Usercentrics, Klaro), Set-Cookie flags, privacy/cookie/do-not-sell links → score + issues + fix plan |
| `audit_privacy_html` | Audit page HTML offline, before deploy or for staging/private pages |
| `classify_cookies` | Classify cookie names by provider, category, purpose, consent need — drafts your cookie-policy table |
| `compare_privacy` | Rank 2–5 URLs by privacy/cookie score (clients, competitors, before/after) |
| `consent_checklist` | Engineering checklist for consent that actually gates: default-denied, equal Reject, consent record, browser verification |

Checks include: non-essential trackers with no consent signal, trackers beside a consent tool (unverified gating), undisclosed session replay, missing privacy/cookie/do-not-sell links, cookies without Secure, `SameSite=None` without Secure, unknown cookies, and cookies living beyond ~13 months.

## Honest scope

This reads static first-response signals. It does **not** run JavaScript, click Accept/Reject, or prove trackers are blocked before consent — a banner's presence is not compliance, and the report says so. Tracker/consent detection is signature-based; a self-hosted or renamed script can be missed, and cookies set later by JavaScript are not seen. It is an engineering check, not legal advice or a compliance certification; requirements differ by jurisdiction (GDPR/ePrivacy, CCPA/CPRA, PIPA, LGPD). Only audit sites you own or have permission to check.

## Sibling tools

- [plugin-preflight-mcp](https://github.com/kshnice7-hue/plugin-preflight-mcp) — pre-install security audit for MCP servers and Claude Code plugins
- [email-auth-audit-mcp](https://github.com/kshnice7-hue/email-auth-audit-mcp) — SPF/DKIM/DMARC audit
- [a11y-audit-mcp](https://github.com/kshnice7-hue/a11y-audit-mcp) — WCAG 2.1 AA accessibility audit
- [ai-visibility-audit-mcp](https://github.com/kshnice7-hue/ai-visibility-audit-mcp) — AI-search (GEO) readiness audit

## License

MIT
