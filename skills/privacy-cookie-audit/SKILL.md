---
name: privacy-cookie-audit
description: Use when launching or changing a website, adding analytics/ads/chat/session-replay tools, or when the user asks about cookies, GDPR/CCPA consent, privacy policy, or trackers. Audit the page instead of guessing what it loads.
---

# Privacy & cookie audit

Whenever you launch a site or add a third-party script (analytics, ads, chat, heatmaps):

1. Run `audit_privacy_url` on the page (or `audit_privacy_html` for staging/private pages). Never state a site's tracker/cookie status from memory.
2. Fix critical/serious issues first: non-essential trackers with no consent signal, undisclosed session replay, missing privacy-policy link, insecure cookies.
3. Use `classify_cookies` to draft the cookie table and `consent_checklist` for the gating setup. A banner's presence does not prove tags wait for consent — verify in a real browser (fresh profile, before choice / after Reject / after Accept).
4. Re-audit after every tag or plugin change and report the score honestly. This is an engineering check, not legal advice or compliance certification.
