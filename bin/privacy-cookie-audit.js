#!/usr/bin/env node
'use strict';
const { auditUrl, auditHtml, classifyCookies, compareUrls, consentChecklist } = require('../src/lib');

const TOOLS = [
  { name:'audit_privacy_url', description:'Static privacy/cookie audit of a public URL first response: detect analytics/advertising/session-replay trackers, consent tools (Cookiebot/OneTrust/CookieYes...), Set-Cookie flags, privacy/cookie/do-not-sell links. Returns 0-100 score, issues, fix plan. Does not run JavaScript or prove consent gating.',
    inputSchema:{ type:'object', properties:{ url:{type:'string'} }, required:['url'] } },
  { name:'audit_privacy_html', description:'Offline audit of page HTML (plus optional set_cookie header strings) before deploy or for staging/private pages. Same scoring, no network.',
    inputSchema:{ type:'object', properties:{ html:{type:'string'}, url:{type:'string'}, set_cookie:{type:'array',items:{type:'string'}} }, required:['html'] } },
  { name:'classify_cookies', description:'Classify cookie names (_ga, _fbp, session, csrftoken...) by provider, category, purpose, and whether prior consent is usually needed. Drafts a cookie-policy table.',
    inputSchema:{ type:'object', properties:{ cookie_names:{type:'array',items:{type:'string'}} }, required:['cookie_names'] } },
  { name:'compare_privacy', description:'Audit 2-5 public URLs and rank them by privacy/cookie score. Useful for client, competitor, or before/after checks.',
    inputSchema:{ type:'object', properties:{ urls:{type:'array',items:{type:'string'},minItems:2,maxItems:5} }, required:['urls'] } },
  { name:'consent_checklist', description:'Engineering checklist for a consent setup that actually gates trackers: default-denied, equal Reject, consent record, policy links, browser verification steps.',
    inputSchema:{ type:'object', properties:{ site:{type:'string'}, trackers:{type:'array',items:{type:'string'}} } } },
];

async function callTool(name, args = {}) {
  switch (name) {
    case 'audit_privacy_url': return auditUrl(args.url);
    case 'audit_privacy_html': return auditHtml(args);
    case 'classify_cookies': return classifyCookies(args.cookie_names);
    case 'compare_privacy': return compareUrls(args.urls);
    case 'consent_checklist': return consentChecklist(args);
    default: throw new Error(`Unknown tool: ${name}`);
  }
}

async function runCli(argv) {
  const target = argv.find(a => !a.startsWith('--'));
  if (!target) { console.error('Usage: privacy-cookie-audit <url> [--fail-on=critical|serious|moderate|minor]'); process.exit(2); }
  const failOn = (argv.find(a => a.startsWith('--fail-on=')) || '').split('=')[1];
  const result = await auditUrl(target);
  console.log(JSON.stringify(result, null, 2));
  if (failOn) {
    const order = ['minor','moderate','serious','critical'];
    if (result.issues.some(i => order.indexOf(i.severity) >= order.indexOf(failOn))) process.exit(1);
  }
}

function runMcp() {
  process.stdout.on('error', () => process.exit(0));
  let buf = '';
  process.stdin.setEncoding('utf8');
  process.stdin.on('data', async chunk => {
    buf += chunk; let idx;
    while ((idx = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, idx).trim(); buf = buf.slice(idx + 1);
      if (!line) continue;
      let msg; try { msg = JSON.parse(line); } catch { continue; }
      const reply = obj => process.stdout.write(JSON.stringify(obj) + '\n');
      if (msg.method === 'initialize') reply({ jsonrpc:'2.0', id:msg.id, result:{ protocolVersion: msg.params?.protocolVersion || '2024-11-05', capabilities:{ tools:{} }, serverInfo:{ name:'privacy-cookie-audit-mcp', version:'0.1.0' } } });
      else if (msg.method === 'tools/list') reply({ jsonrpc:'2.0', id:msg.id, result:{ tools:TOOLS } });
      else if (msg.method === 'tools/call') {
        try { const out = await callTool(msg.params.name, msg.params.arguments || {});
          reply({ jsonrpc:'2.0', id:msg.id, result:{ content:[{ type:'text', text:JSON.stringify(out, null, 2) }] } });
        } catch (e) { reply({ jsonrpc:'2.0', id:msg.id, result:{ isError:true, content:[{ type:'text', text:`Error: ${e.message}` }] } }); }
      }
      else if (msg.method === 'ping') reply({ jsonrpc:'2.0', id:msg.id, result:{} });
      else if (msg.id !== undefined && !String(msg.method || '').startsWith('notifications/'))
        reply({ jsonrpc:'2.0', id:msg.id, error:{ code:-32601, message:`Method not found: ${msg.method}` } });
    }
  });
}

if (process.argv.length > 2) runCli(process.argv.slice(2)).catch(e => { console.error(e.message); process.exit(2); });
else runMcp();
