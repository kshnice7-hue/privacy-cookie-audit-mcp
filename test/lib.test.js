'use strict';
const test = require('node:test');
const assert = require('node:assert');
const { auditHtml, classifyCookies, consentChecklist, assertPublicUrl, parseSetCookie } = require('../src/lib');

test('trackers without consent signal is critical', () => {
  const r = auditHtml({ html: '<script src="https://www.googletagmanager.com/gtag/js?id=G-ABC12345"></script><script>fbq("init","1")</script>', url: 'https://example.com/' });
  assert.ok(r.trackers.some(t => t.id === 'meta-pixel'));
  assert.ok(r.issues.some(i => i.code === 'trackers-no-consent-signal' && i.severity === 'critical'));
  assert.ok(r.score < 60);
});

test('clean page with policies scores high', () => {
  const r = auditHtml({ html: '<a href="/privacy">Privacy Policy</a> <a href="/cookies">Cookie Policy</a>', url: 'https://example.com/' });
  assert.strictEqual(r.score, 100);
  assert.strictEqual(r.grade, 'A');
});

test('consent tool present downgrades to unverified warning', () => {
  const r = auditHtml({ html: '<script src="https://consent.cookiebot.com/uc.js"></script><script>gtag("config","G-ABC12345")</script><a href="/privacy">Privacy</a><a href="/cookie-policy">Cookies</a>', url: 'https://example.com/' });
  assert.ok(r.consent_tools.some(t => t.id === 'cookiebot'));
  assert.ok(r.issues.some(i => i.code === 'trackers-with-consent-tool-unverified'));
  assert.ok(!r.issues.some(i => i.severity === 'critical'));
});

test('session replay flagged serious', () => {
  const r = auditHtml({ html: '<script src="https://static.hotjar.com/c/hotjar-1.js"></script><a href="/privacy">Privacy</a>', url: 'https://example.com/' });
  assert.ok(r.issues.some(i => i.code === 'session-replay-present'));
});

test('classify known and unknown cookies', () => {
  const r = classifyCookies(['_ga', '_fbp', 'sessionid', 'csrftoken', 'mystery_cookie']);
  assert.strictEqual(r.summary.consent_needed, 2);
  assert.strictEqual(r.summary.strictly_necessary, 2);
  assert.strictEqual(r.summary.unknown, 1);
});

test('set-cookie flags parsed and insecure flagged', () => {
  const c = parseSetCookie('_ga=GA1.2.3; Path=/; Max-Age=63072000');
  assert.strictEqual(c.category, 'analytics');
  const r = auditHtml({ html: '<a href="/privacy">Privacy</a><a href="/cookies">Cookies</a>', url: 'https://example.com/', set_cookie: ['_ga=GA1.2.3; Path=/; Max-Age=63072000'] });
  assert.ok(r.issues.some(i => i.code === 'cookie-not-secure'));
  assert.ok(r.issues.some(i => i.code === 'cookie-long-lived'));
});

test('private URLs rejected', () => {
  assert.throws(() => assertPublicUrl('http://127.0.0.1/admin'));
  assert.throws(() => assertPublicUrl('http://192.168.1.1/'));
  assert.throws(() => assertPublicUrl('https://localhost/'));
  assert.throws(() => assertPublicUrl('file:///etc/passwd'));
  assert.ok(assertPublicUrl('https://example.com/'));
});

test('checklist includes browser verification and tracker names', () => {
  const r = consentChecklist({ site: 'example.com', trackers: ['Meta Pixel'] });
  assert.ok(r.checklist.some(s => /fresh profile/i.test(s)));
  assert.ok(r.checklist.some(s => s.includes('Meta Pixel')));
});
