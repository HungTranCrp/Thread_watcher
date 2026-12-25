import crypto from 'node:crypto';

export const config = { path: '/*' };

const { APP_ID, APP_SECRET, BASE_URL, CONTACT_EMAIL, THREADS_TOKEN, TEST_PASSWORD } = process.env;
const testMode = Boolean(THREADS_TOKEN && TEST_PASSWORD?.length >= 12);
const hash = v => crypto.createHash('sha256').update(v).digest();
const REDIRECT = `${BASE_URL}/callback`;

// The access token is kept only in an AES-256-GCM encrypted cookie
const key = () => crypto.createHash('sha256').update(`session:${APP_SECRET}`).digest();
function seal(token) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key(), iv);
  const enc = Buffer.concat([c.update(JSON.stringify({ token, exp: Date.now() + 3600e3 })), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), enc]).toString('base64url');
}
function open(value) {
  try {
    const b = Buffer.from(value, 'base64url');
    const d = crypto.createDecipheriv('aes-256-gcm', key(), b.subarray(0, 12), { authTagLength: 16 });
    d.setAuthTag(b.subarray(12, 28));
    const { token, exp } = JSON.parse(Buffer.concat([d.update(b.subarray(28)), d.final()]));
    return exp > Date.now() ? token : null;
  } catch { return null; }
}

const esc = s => String(s ?? '').replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
const cookie = (req, name) => (req.headers.get('cookie') || '').match(new RegExp(`(?:^|; )${name}=([^;]+)`))?.[1];
const setCookie = (n, v, age = 3600) => `${n}=${v}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${age}`;

function send(body, status = 200) {
  return new Response(`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Leather Care Finder</title><style>
:root{color-scheme:light dark}
body{font:17px/1.6 system-ui,sans-serif;max-width:40rem;margin:auto;padding:1.5rem}
h1{font-family:Georgia,serif;border-bottom:3px dashed #9a5b2e;padding-bottom:.5rem}
input,button,.btn{font:inherit;padding:.6rem .9rem;border-radius:4px;border:1px solid #9a5b2e}
button,.btn{background:#7a4320;color:#fff;text-decoration:none;display:inline-block}
input{width:60%}article{border-bottom:1px solid #9996;padding:.8rem 0;overflow-wrap:anywhere}
</style><h1>Leather Care Finder</h1>${body}<p><a href="/privacy">Privacy policy</a></p></html>`, { status, headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' } });
}
const redirect = (to, cookies = []) => {
  const headers = new Headers({ Location: to });
  cookies.forEach(c => headers.append('Set-Cookie', c));
  return new Response(null, { status: 302, headers });
};
const searchForm = q => `<form action="/search"><input name="q" required aria-label="Keyword" placeholder="sửa túi" value="${esc(q)}"> <button>Search</button></form><p><a href="/logout">Log out</a></p>`;

export default async function handler(req) {
  const url = new URL(req.url);
  const token = open(cookie(req, 'sid') || '');
  try {
    switch (url.pathname) {
      case '/':
        return send(token ? searchForm('') : `<p>Find public Threads posts from people asking for leather repair help.</p><a class="btn" href="/login">Log in with Threads</a>${testMode ? '<form method="post" action="/test"><p><input type="password" name="p" required aria-label="Test password" placeholder="Test password"> <button>Test</button></p></form>' : ''}`);
      case '/test': {
        if (!testMode || req.method !== 'POST') return redirect('/');
        const given = new URLSearchParams(await req.text()).get('p') || '';
        if (!crypto.timingSafeEqual(hash(given), hash(TEST_PASSWORD))) return send('<p>Wrong password. <a href="/">Try again</a></p>', 401);
        return redirect('/', [setCookie('sid', seal(THREADS_TOKEN))]);
      }
      case '/login': {
        const state = crypto.randomBytes(16).toString('hex');
        const p = new URLSearchParams({ client_id: APP_ID, redirect_uri: REDIRECT, scope: 'threads_basic,threads_keyword_search', response_type: 'code', state });
        return redirect(`https://threads.net/oauth/authorize?${p}`, [setCookie('state', state, 600)]);
      }
      case '/callback': {
        const code = url.searchParams.get('code');
        if (!code || url.searchParams.get('state') !== cookie(req, 'state')) return send('<p>Login was not completed. <a href="/login">Try again</a></p>', 400);
        const r = await fetch('https://graph.threads.net/oauth/access_token', { method: 'POST', body: new URLSearchParams({ client_id: APP_ID, client_secret: APP_SECRET, grant_type: 'authorization_code', redirect_uri: REDIRECT, code }) });
        const data = await r.json();
        if (!data.access_token) return send(`<p>Threads did not return a token: ${esc(data.error_message || data.error?.message)}</p>`, 502);
        return redirect('/', [setCookie('sid', seal(data.access_token))]);
      }
      case '/search': {
        if (!token) return redirect('/');
        const q = url.searchParams.get('q') || '';
        const p = new URLSearchParams({ q, search_type: 'RECENT', fields: 'id,text,permalink,username,timestamp', access_token: token });
        const data = await (await fetch(`https://graph.threads.net/v1.0/keyword_search?${p}`)).json();
        if (data.error) return send(searchForm(q) + `<p>Search failed: ${esc(data.error.message)}</p>`, 502);
        const list = data.data.map(x => `<article><b>@${esc(x.username)}</b> <small>${esc(x.timestamp?.slice(0, 10))}</small><p>${esc(x.text)}</p><a href="${esc(x.permalink)}" target="_blank" rel="noopener">View on Threads</a></article>`).join('');
        return send(searchForm(q) + (list || '<p>No posts found. Try a shorter keyword.</p>'));
      }
      case '/logout':
        return redirect('/', [setCookie('sid', '', 0)]);
      case '/privacy':
        return send(`<h2>Privacy policy</h2>
<p>This tool is run by a leather repair shop in Hanoi, Vietnam.</p>
<p>When you log in with Threads, we receive an access token. It is stored only in an encrypted cookie in your browser, expires after one hour and is removed when you log out. We use it only to search public posts by keyword.</p>
<p>Search results (username, post text, date, link) are shown on screen and are not saved, sold or shared. Keywords you enter are sent to Threads to run the search.</p>
<p>We set cookies only to keep you logged in. Our hosting provider may keep technical logs, which can include search keywords.</p>
<p>To ask for data deletion or ask a question, email ${esc(CONTACT_EMAIL)}. You can also remove this app in Threads under Website permissions.</p>`);
      case '/deauthorize':
      case '/delete-data':
        return Response.json({ url: `${BASE_URL}/privacy`, confirmation_code: crypto.randomUUID() });
      default:
        return send('<p>Page not found.</p>', 404);
    }
  } catch (e) {
    console.error(e.message);
    send('<p>Something went wrong. <a href="/">Go back</a> and try again.</p>', 500);
  }
}
