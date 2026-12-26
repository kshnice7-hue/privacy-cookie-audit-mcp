'use strict';

// Privacy & cookie audit: static signals from one page response.
// Honest scope: this cannot click Accept/Reject or prove trackers are
// blocked before consent. It inventories what a first response loads.

const TRACKERS = [
  { id:'google-analytics', name:'Google Analytics', category:'analytics', patterns:[/google-analytics\.com/i,/gtag\(/i,/\bG-[A-Z0-9]{6,}\b/,/\bUA-\d{4,}-\d+\b/] },
  { id:'google-tag-manager', name:'Google Tag Manager', category:'tag-manager', patterns:[/googletagmanager\.com/i,/\bGTM-[A-Z0-9]{5,}\b/] },
  { id:'google-ads', name:'Google Ads', category:'advertising', patterns:[/googleadservices\.com/i,/doubleclick\.net/i,/\bAW-\d{6,}\b/] },
  { id:'meta-pixel', name:'Meta Pixel', category:'advertising', patterns:[/connect\.facebook\.net/i,/fbq\(/i] },
  { id:'tiktok-pixel', name:'TikTok Pixel', category:'advertising', patterns:[/analytics\.tiktok\.com/i,/ttq\./i] },
  { id:'linkedin-insight', name:'LinkedIn Insight Tag', category:'advertising', patterns:[/snap\.licdn\.com/i,/_linkedin_partner_id/i] },
  { id:'microsoft-clarity', name:'Microsoft Clarity', category:'session-replay', patterns:[/clarity\.ms/i] },
  { id:'hotjar', name:'Hotjar', category:'session-replay', patterns:[/static\.hotjar\.com/i,/hotjar\.com/i] },
  { id:'fullstory', name:'FullStory', category:'session-replay', patterns:[/fullstory\.com/i,/edge\.fullstory\.com/i] },
  { id:'mixpanel', name:'Mixpanel', category:'analytics', patterns:[/cdn\.mxpnl\.com/i,/mixpanel\.init/i] },
  { id:'amplitude', name:'Amplitude', category:'analytics', patterns:[/cdn\.amplitude\.com/i,/amplitude\.getInstance/i] },
  { id:'segment', name:'Segment', category:'analytics', patterns:[/cdn\.segment\.com/i,/analytics\.load\(/i] },
  { id:'intercom', name:'Intercom', category:'support-chat', patterns:[/widget\.intercom\.io/i,/intercomSettings/i] },
  { id:'crisp', name:'Crisp', category:'support-chat', patterns:[/client\.crisp\.chat/i] },
  { id:'hubspot', name:'HubSpot', category:'marketing', patterns:[/js\.hs-scripts\.com/i,/js\.hsforms\.net/i] },
  { id:'plausible', name:'Plausible', category:'privacy-analytics', patterns:[/plausible\.io/i] },
  { id:'posthog', name:'PostHog', category:'analytics', patterns:[/posthog\.com/i,/posthog\.init/i] },
  { id:'sentry', name:'Sentry', category:'error-tracking', patterns:[/browser\.sentry-cdn\.com/i,/sentry\.io/i] },
];

const CONSENT_TOOLS = [
  { id:'cookiebot', name:'Cookiebot', patterns:[/cookiebot\.com/i,/Cookiebot/i] },
  { id:'onetrust', name:'OneTrust', patterns:[/onetrust\.com/i,/optanon/i] },
  { id:'cookieyes', name:'CookieYes', patterns:[/cookieyes\.com/i,/cky-/i] },
  { id:'osano', name:'Osano', patterns:[/osano\.com/i] },
  { id:'iubenda', name:'iubenda', patterns:[/iubenda\.com/i] },
  { id:'termly', name:'Termly', patterns:[/termly\.io/i] },
  { id:'complianz', name:'Complianz', patterns:[/complianz/i,/cmplz-/i] },
  { id:'usercentrics', name:'Usercentrics', patterns:[/usercentrics\.eu/i,/uc-embed/i] },
  { id:'klaro', name:'Klaro', patterns:[/klaro/i] },
];

const KNOWN_COOKIES = [
  { match:/^_ga(_.*)?$/, name:'Google Analytics', category:'analytics', purpose:'Distinguishes users / sessions for GA measurement.' },
  { match:/^_gid$/, name:'Google Analytics', category:'analytics', purpose:'Distinguishes users for 24 hours.' },
  { match:/^_gat/, name:'Google Analytics', category:'analytics', purpose:'Throttles request rate.' },
  { match:/^_gcl_/, name:'Google Ads', category:'advertising', purpose:'Stores ad-click information for conversion measurement.' },
  { match:/^_fbp$/, name:'Meta Pixel', category:'advertising', purpose:'Browser identifier for Meta advertising measurement.' },
  { match:/^_fbc$/, name:'Meta Pixel', category:'advertising', purpose:'Stores Meta ad click identifier.' },
  { match:/^_ttp$/, name:'TikTok Pixel', category:'advertising', purpose:'TikTok advertising measurement identifier.' },
  { match:/^_hj/, name:'Hotjar', category:'session-replay', purpose:'Hotjar session / heatmap identifier.' },
  { match:/^_clck$|^_clsk$/, name:'Microsoft Clarity', category:'session-replay', purpose:'Clarity user / session identifier.' },
  { match:/^mp_.*_mixpanel$/, name:'Mixpanel', category:'analytics', purpose:'Mixpanel distinct-id / super-properties store.' },
  { match:/^ajs_/, name:'Segment', category:'analytics', purpose:'Segment anonymous / user identity.' },
  { match:/^hubspotutk$/, name:'HubSpot', category:'marketing', purpose:'HubSpot visitor tracking token.' },
  { match:/^__hstc$|^__hssc$|^__hssrc$/, name:'HubSpot', category:'marketing', purpose:'HubSpot session tracking.' },
  { match:/^intercom-/, name:'Intercom', category:'support-chat', purpose:'Intercom messenger identity / session.' },
  { match:/^(session|sessionid|connect\.sid|PHPSESSID|JSESSIONID)$/i, name:'Session', category:'strictly-necessary', purpose:'Likely login / application session. Verify it is not used for tracking.' },
  { match:/^(csrftoken|_csrf|xsrf-token|XSRF-TOKEN)$/i, name:'CSRF token', category:'strictly-necessary', purpose:'Cross-site request forgery protection.' },
  { match:/^(cookieconsent|cookie_consent|consent|gdpr|cc_cookie|CookieConsent|OptanonConsent)$/i, name:'Consent record', category:'strictly-necessary', purpose:'Stores the visitor consent choice.' },
  { match:/^(lang|locale|theme|timezone)$/i, name:'Preference', category:'functional', purpose:'Stores a display / language preference.' },
];

function issue(severity, code, message, fix) { return { severity, code, message, fix }; }

function classifyCookie(name) {
  const clean = String(name || '').trim();
  const hit = KNOWN_COOKIES.find(k => k.match.test(clean));
  if (!hit) return { name: clean, provider: 'unknown', category: 'unknown',
    purpose: 'Not in the built-in catalogue. Identify the owner and purpose before listing it in a cookie policy.',
    consent_needed: 'unknown — treat as non-essential until proven otherwise' };
  const necessary = hit.category === 'strictly-necessary';
  return { name: clean, provider: hit.name, category: hit.category, purpose: hit.purpose,
    consent_needed: necessary ? 'usually no (strictly necessary)' : 'yes in GDPR/ePrivacy-style regimes, before it is set' };
}

function classifyCookies(names) {
  if (!Array.isArray(names) || !names.length) throw new Error('cookie_names must be a non-empty array');
  const cookies = names.slice(0, 100).map(classifyCookie);
  return { cookies,
    summary: {
      total: cookies.length,
      consent_needed: cookies.filter(c => c.consent_needed.startsWith('yes')).length,
      unknown: cookies.filter(c => c.category === 'unknown').length,
      strictly_necessary: cookies.filter(c => c.category === 'strictly-necessary').length,
    },
    note: 'Classification is by well-known cookie name only. Confirm provider, expiry, and purpose with the vendor docs before publishing a cookie table.' };
}

function parseSetCookie(header) {
  const parts = String(header).split(';').map(s => s.trim());
  const [name] = (parts[0] || '').split('=');
  const attrs = {};
  for (const p of parts.slice(1)) {
    const i = p.indexOf('=');
    if (i > 0) attrs[p.slice(0, i).toLowerCase()] = p.slice(i + 1);
    else attrs[p.toLowerCase()] = true;
  }
  return { name: (name || '').trim(), secure: !!attrs.secure, http_only: !!attrs.httponly,
    same_site: attrs.samesite || null, max_age: attrs['max-age'] || null,
    expires: attrs.expires || null, domain: attrs.domain || null, path: attrs.path || null,
    ...classifyCookie((name || '').trim()) };
}

function extractLinks(html, baseUrl) {
  const links = [];
  const re = /<a\b[^>]*href\s*=\s*["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi;
  let m;
  while ((m = re.exec(html)) && links.length < 500) {
    const text = m[2].replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
    let href = m[1];
    try { if (baseUrl) href = new URL(href, baseUrl).href; } catch { /* keep raw */ }
    links.push({ href, text });
  }
  return links;
}

function findPolicyLinks(links) {
  const find = (re) => links.filter(l => re.test(l.href) || re.test(l.text)).slice(0, 5);
  return {
    privacy: find(/privacy|개인정보/i),
    cookie: find(/cookie|쿠키/i),
    terms: find(/terms|이용약관/i),
    do_not_sell: find(/do[- ]not[- ]sell|do[- ]not[- ]share|your privacy choices/i),
    accessibility: find(/accessibility|접근성/i),
  };
}

function detect(html, catalog) {
  return catalog.filter(t => t.patterns.some(p => p.test(html)))
    .map(t => ({ id: t.id, name: t.name, category: t.category }));
}

function auditHtml(args = {}) {
  const html = String(args.html || '');
  if (!html) throw new Error('html is required');
  const url = args.url || null;
  const setCookies = Array.isArray(args.set_cookie) ? args.set_cookie : (args.set_cookie ? [args.set_cookie] : []);
  const cookies = setCookies.map(parseSetCookie);
  const trackers = detect(html, TRACKERS);
  const consentTools = detect(html, CONSENT_TOOLS);
  const genericBanner = /cookie|consent|gdpr/i.test(html) &&
    /(accept|reject|manage|preferences|동의|거부|설정)/i.test(html);
  const links = extractLinks(html, url);
  const policies = findPolicyLinks(links);
  const issues = [];
  const nonEssential = trackers.filter(t => !['privacy-analytics','error-tracking'].includes(t.category));

  if (nonEssential.length && !consentTools.length && !genericBanner)
    issues.push(issue('critical','trackers-no-consent-signal',
      `${nonEssential.length} non-essential tracker(s) load in the first response (${nonEssential.map(t=>t.name).join(', ')}) with no consent tool or banner signal in the HTML.`,
      'Gate analytics/advertising/session-replay tags behind prior consent (e.g. Consent Mode default-denied), or remove them. Then verify with a real browser that nothing fires before Accept and that Reject stops them.'));
  else if (nonEssential.length && consentTools.length)
    issues.push(issue('moderate','trackers-with-consent-tool-unverified',
      `Trackers (${nonEssential.map(t=>t.name).join(', ')}) and a consent tool (${consentTools.map(t=>t.name).join(', ')}) are both present, but static HTML cannot prove tags wait for consent.`,
      'Test in a browser: fresh profile, check network/cookies before choosing, after Reject, and after Accept. Static presence of a banner is not compliance.'));
  if (!policies.privacy.length)
    issues.push(issue('serious','privacy-policy-link-missing',
      'No privacy-policy link found on this page.',
      'Link a privacy policy from the footer (and at signup/checkout) naming what you collect, why, processors, retention, and user rights.'));
  if ((trackers.length || cookies.length) && !policies.cookie.length)
    issues.push(issue('moderate','cookie-policy-link-missing',
      'Trackers/cookies are present but no cookie-policy link was found.',
      'Publish a cookie table (name, provider, purpose, expiry, category) and link it from the banner and footer. Use classify_cookies to draft it.'));
  if (trackers.some(t => t.category === 'advertising') && !policies.do_not_sell.length)
    issues.push(issue('minor','do-not-sell-link-missing',
      'Advertising trackers present but no "Do Not Sell/Share" or "Your Privacy Choices" link found (relevant for California CCPA/CPRA audiences).',
      'Add the opt-out link/mechanism if you have California visitors, and honor Global Privacy Control signals.'));
  for (const c of cookies) {
    if (url && url.startsWith('https:') && !c.secure)
      issues.push(issue('serious','cookie-not-secure',`Cookie "${c.name}" is set without Secure on an HTTPS page.`,'Add Secure (and HttpOnly/SameSite where appropriate).'));
    if (c.same_site && /^none$/i.test(c.same_site) && !c.secure)
      issues.push(issue('serious','cookie-samesite-none-insecure',`Cookie "${c.name}" uses SameSite=None without Secure; browsers reject it.`,'Add Secure, or use SameSite=Lax/Strict.'));
    if (c.category === 'unknown')
      issues.push(issue('minor','cookie-unknown',`Cookie "${c.name}" is not in the known catalogue; its purpose is undocumented here.`,'Identify its owner/purpose/expiry and add it to the cookie table, or remove it.'));
    const days = c.max_age ? Number(c.max_age) / 86400 : null;
    if (days && days > 395)
      issues.push(issue('minor','cookie-long-lived',`Cookie "${c.name}" lives ~${Math.round(days)} days, beyond the ~13-month guidance several regulators use for consent/analytics cookies.`,'Shorten expiry to the minimum the purpose needs.'));
  }
  if (trackers.some(t => t.category === 'session-replay'))
    issues.push(issue('serious','session-replay-present',
      `Session-replay tool detected (${trackers.filter(t=>t.category==='session-replay').map(t=>t.name).join(', ')}). These record visitor behavior and are a frequent privacy-litigation target when undisclosed or unconsented.`,
      'Disclose it explicitly, gate it behind consent, mask inputs/text by default, and never record password/payment fields.'));

  const ded = { critical:30, serious:15, moderate:8, minor:3 };
  const seen = new Set();
  const deduped = issues.filter(i => { const k = i.code + i.message; return !seen.has(k) && seen.add(k); });
  const order = { critical:0, serious:1, moderate:2, minor:3 };
  deduped.sort((a,b) => order[a.severity] - order[b.severity]);
  const score = Math.max(0, 100 - deduped.reduce((s,i) => s + ded[i.severity], 0));
  const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';
  return { url, score, grade, trackers, consent_tools: consentTools,
    generic_banner_signal: !!genericBanner, cookies,
    policy_links: Object.fromEntries(Object.entries(policies).map(([k,v]) => [k, v.map(l=>l.href)])),
    issues: deduped, fix_plan: deduped.map(i => `[${i.severity}] ${i.fix}`),
    honest_scope: 'Static first-response signals only. This does not click Accept/Reject, run JavaScript, or prove trackers are blocked before consent, and it is not legal advice or a compliance certification.' };
}

function assertPublicUrl(input) {
  let u;
  try { u = new URL(String(input)); } catch { throw new Error(`Invalid URL: ${input}`); }
  if (!['http:','https:'].includes(u.protocol)) throw new Error('Only http/https URLs can be audited');
  const host = u.hostname.toLowerCase();
  if (host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal') || host.endsWith('.test'))
    throw new Error('Only public URLs can be audited');
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host)) {
    const [a,b] = host.split('.').map(Number);
    if (a === 10 || a === 127 || a === 0 || (a === 172 && b >= 16 && b <= 31) ||
        (a === 192 && b === 168) || (a === 169 && b === 254) || a >= 224)
      throw new Error('Only public URLs can be audited (private/reserved IP)');
  }
  if (host.includes(':')) throw new Error('IP-literal URLs are not audited; use a public hostname');
  return u;
}

async function auditUrl(input, fetchImpl = fetch) {
  let u = assertPublicUrl(input);
  let res;
  for (let hop = 0; hop <= 5; hop++) {
    res = await fetchImpl(u.href, { redirect: 'manual',
      headers: { 'user-agent': 'privacy-cookie-audit-mcp/0.1 (+static privacy signals check)' },
      signal: AbortSignal.timeout(15000) });
    if ([301,302,303,307,308].includes(res.status)) {
      const loc = res.headers.get('location');
      if (!loc) break;
      u = assertPublicUrl(new URL(loc, u).href);
      continue;
    }
    break;
  }
  const html = (await res.text()).slice(0, 2_000_000);
  let setCookie = [];
  try { setCookie = res.headers.getSetCookie ? res.headers.getSetCookie() : []; } catch { setCookie = []; }
  if (!setCookie.length && res.headers.get('set-cookie')) setCookie = [res.headers.get('set-cookie')];
  const out = auditHtml({ html, url: u.href, set_cookie: setCookie });
  return { ...out, status: res.status, final_url: u.href, checked: 'live first response (no JavaScript execution)' };
}

async function compareUrls(urls) {
  if (!Array.isArray(urls) || urls.length < 2 || urls.length > 5)
    throw new Error('urls must contain 2-5 URLs');
  const results = [];
  for (const u of urls) {
    try { const r = await auditUrl(u); results.push({ url: r.final_url, score: r.score, grade: r.grade,
      trackers: r.trackers.map(t=>t.name), consent_tools: r.consent_tools.map(t=>t.name),
      top_issues: r.issues.slice(0,3).map(i=>i.code) }); }
    catch (e) { results.push({ url: u, error: e.message }); }
  }
  results.sort((a,b) => (b.score ?? -1) - (a.score ?? -1));
  return { ranking: results };
}

function consentChecklist(args = {}) {
  const trackers = Array.isArray(args.trackers) ? args.trackers : [];
  return {
    site: args.site || null,
    principle: 'Nothing non-essential fires before consent; Reject is as easy as Accept; the choice is recorded and changeable.',
    checklist: [
      'Inventory every tracker/cookie (run audit_privacy_url + classify_cookies) and assign each a category: strictly necessary, functional, analytics, advertising, session replay.',
      'Default-denied: analytics/advertising/session-replay tags do not load or set cookies before consent (Consent Mode / tag-manager consent triggers).',
      'Banner offers Accept and Reject with equal prominence, plus granular categories; no pre-ticked boxes, no cookie wall unless legally advised.',
      'Record consent (who/when/what version) and provide a persistent "Cookie settings" link to change or withdraw it.',
      'Publish privacy + cookie policies listing each cookie name, provider, purpose, expiry; link them from banner and footer.',
      'Honor opt-out signals: Global Privacy Control and, for California audiences, a Do Not Sell/Share mechanism.',
      'Verify in a real browser: fresh profile -> no non-essential cookies/network before choice; Reject -> still none; Accept -> only the accepted categories.',
      'Re-audit after every tag/plugin/marketing change; new tools are the usual way banners silently break.',
      ...(trackers.length ? [`Specifically gate and disclose: ${trackers.join(', ')}.`] : []),
    ],
    note: 'Engineering checklist, not legal advice. Requirements differ by jurisdiction (GDPR/ePrivacy, CCPA/CPRA, PIPA, LGPD...); confirm with counsel for your audience.' };
}

module.exports = { auditHtml, auditUrl, compareUrls, classifyCookies, classifyCookie,
  consentChecklist, parseSetCookie, assertPublicUrl, TRACKERS, CONSENT_TOOLS };
