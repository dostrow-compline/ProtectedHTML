// Daniel Ostrow 2025 <dostrowh@gmail.com>

import fs from 'node:fs/promises';
import crypto from 'node:crypto';
import path from 'node:path';

function deriveKey(password, salt, iterations = 250_000, keyLen = 32) {
  return crypto.pbkdf2Sync(Buffer.from(password, 'utf8'), salt, iterations, keyLen, 'sha256');
}

function encryptAesGcm(plaintextBytes, password) {
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const key = deriveKey(password, salt);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([cipher.update(plaintextBytes), cipher.final()]);
  const tag = cipher.getAuthTag();
  return { salt, iv, tag, ciphertext };
}

function b64(buf) { return Buffer.from(buf).toString('base64'); }

function generateHtml(payload, title = 'Protected Document') {
  const { salt, iv, tag, ciphertext } = payload;
  return `<!doctype html><meta charset="utf-8"><title>${title}</title>
<meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'none'; base-uri 'none'; form-action 'none'">
<meta http-equiv="Referrer-Policy" content="no-referrer">
<style>
  :root { --fg: #111; --muted: #666; --bg: #fff; }
  html, body { margin: 0; padding: 0; font-family: -apple-system, BlinkMacSystemFont, Segoe UI, Roboto, Helvetica, Arial, sans-serif; background: var(--bg); color: var(--fg); }
  .wrap { padding: 12px 16px; max-width: 720px; margin: 0 auto; }
  .modal{position:fixed;inset:0;background:rgba(0,0,0,.5);display:flex;align-items:center;justify-content:center;z-index:99999}
  .dialog{background:#fff;border-radius:10px;box-shadow:0 10px 30px rgba(0,0,0,.2);padding:20px;min-width:360px;z-index:100000}
  .dialog h1{margin:0 0 10px 0;font-size:18px}
  .dialog input{width:100%;padding:10px;border:1px solid #ddd;border-radius:8px}
  .dialog button{margin-top:10px;padding:8px 14px;border-radius:8px;border:1px solid #ccc;background:#f6f6f6;cursor:pointer}
  .err{color:#b00020;font-size:12px;height:16px;margin-top:6px}
  .loading{font-size:13px;color:#666;margin-top:8px}
</style>
<div id="gate" class="modal">
  <div class="dialog">
    <h1>Enter password</h1>
    <input id="pwd" type="password" autocomplete="current-password" autofocus placeholder="Password"/>
    <div class="err" id="err"></div>
    <button id="go" type="button">Unlock</button>
    <div class="loading hidden" id="loading" style="display:none">Decrypting…</div>
  </div>
 </div>
<div id="app" class="wrap" style="display:none"></div>
<script type="module">
  const enc = {
    salt: '${b64(salt)}',
    iv: '${b64(iv)}',
    tag: '${b64(tag)}',
    data: '${b64(ciphertext)}'
  };

  const gate = document.getElementById('gate');
  const app = document.getElementById('app');
  const pwd = document.getElementById('pwd');
  const go = document.getElementById('go');
  const err = document.getElementById('err');
  const loading = document.getElementById('loading');

  function b64ToBytes(b){return Uint8Array.from(atob(b), c => c.charCodeAt(0));}

  async function deriveKey(password, saltBytes, iterations=250000, keyLen=32) {
    const enc = new TextEncoder();
    const keyMaterial = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits','deriveKey']);
    return crypto.subtle.deriveKey({name:'PBKDF2', hash:'SHA-256', salt: saltBytes, iterations}, keyMaterial, {name:'AES-GCM', length: keyLen*8}, false, ['decrypt']);
  }

  async function decrypt(password) {
    loading.style.display = '';
    err.textContent = '';
    try {
      const salt = b64ToBytes(enc.salt);
      const iv = b64ToBytes(enc.iv);
      const tag = b64ToBytes(enc.tag);
      const ct = b64ToBytes(enc.data);

      const ctTagged = new Uint8Array(ct.length + tag.length);
      ctTagged.set(ct, 0);
      ctTagged.set(tag, ct.length);

      const key = await deriveKey(password, salt);
      const pt = await crypto.subtle.decrypt({name:'AES-GCM', iv}, key, ctTagged);
      const text = new TextDecoder().decode(pt);
      return text;
    } catch (e) {
      throw new Error('Invalid password or corrupted data');
    } finally {
      loading.style.display = 'none';
    }
  }

  window.__unlock = async () => {
    try {
      const pass = pwd.value;
      pwd.value = '';
      const html = await decrypt(pass);
      // Replace entire document with decrypted HTML
      document.open();
      document.write(html);
      document.close();
    } catch (e) {
      err.textContent = e.message;
    }
  };
  go.addEventListener('click', (e) => { e.preventDefault(); window.__unlock(); });
  pwd.addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); go.click(); } });
</script>`;
}

async function main() {
  const inHtml = process.argv[2];
  const outHtml = process.argv[3] || (inHtml ? inHtml.replace(/\.html?$/i, '') + '_protected.html' : undefined);

  if (!inHtml) {
    process.stderr.write('Usage: node build_protected_html.mjs <input.html> [output.html]\n');
    process.exit(2);
  }

  const source = await fs.readFile(inHtml);

  process.stderr.write('Enter password: ');
  const chunks = [];
  process.stdin.setEncoding('utf8');
  for await (const chunk of process.stdin) { chunks.push(chunk); break; }
  const password = chunks.join('').trim();
  if (!password) throw new Error('Password required');

  const payload = encryptAesGcm(source, password);
  const title = 'Protected: ' + path.basename(inHtml);
  const html = generateHtml(payload, title);
  await fs.writeFile(outHtml, html);
  process.stderr.write(`\nWrote ${outHtml}\n`);
}

main().catch(e => { console.error(e); process.exit(1); });


