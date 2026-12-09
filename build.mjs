// Encrypts src/game.html with the password in env GAME_PASSWORD and writes dist/index.html.
// AES-256-GCM, key from PBKDF2-SHA256. The page asks for the password in the browser,
// decrypts locally, and can remember the derived key on that device.
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { webcrypto as crypto } from "node:crypto";

const password = process.env.GAME_PASSWORD;
if (!password) { console.error("GAME_PASSWORD is not set"); process.exit(1); }

const ITER = 600000;
const enc = new TextEncoder();
const b64 = (buf) => Buffer.from(buf).toString("base64");

const html = readFileSync("src/game.html", "utf8");
const icon = html.match(/<link id="favicon"[^>]*href="([^"]+)"/)[1];

// Deterministic salt so a remembered key survives redeploys (until the password changes).
const salt = new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode("3817:" + password))).slice(0, 16);
const iv = crypto.getRandomValues(new Uint8Array(12));
const baseKey = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveKey"]);
const key = await crypto.subtle.deriveKey(
  { name: "PBKDF2", salt, iterations: ITER, hash: "SHA-256" },
  baseKey, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, enc.encode(html));

const page = `<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="dark">
<meta name="theme-color" content="#0d0f13">
<title>3817</title>
<link rel="icon" type="image/svg+xml" href="${icon}">
<script>try{if(localStorage.getItem("k3817"))document.documentElement.className="auto"}catch(e){}</script>
<style>
:root{
  color-scheme:dark;
  --bg:#0d0f13;--surface:#13161c;--raised:#1a1e26;--line:#242934;--line-strong:#353c4a;
  --text:#e8eaee;--text-2:#a3abba;--text-3:#7d8697;
  --accent:#6c9bff;--accent-hover:#86adff;--accent-ink:#0a1020;--danger:#ff8080;
  --font:ui-sans-serif,system-ui,"Segoe UI Variable Text","Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;
  --ease:cubic-bezier(.22,1,.36,1);
}
*,*::before,*::after{box-sizing:border-box}
html,body{height:100%;margin:0}
body{
  background:var(--bg);color:var(--text);
  font:400 14px/1.5 var(--font);letter-spacing:.005em;-webkit-font-smoothing:antialiased;
  display:flex;align-items:center;justify-content:center;
  padding:24px 24px 10vh;
}
::selection{background:rgba(108,155,255,.35);color:inherit}
:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
form{width:100%;max-width:320px;display:flex;flex-direction:column}
.auto form{visibility:hidden}
label.field{font-size:13px;font-weight:500;color:var(--text-2);margin-bottom:8px}
.pw{position:relative}
input[type=password],input[type=text]{
  width:100%;height:44px;padding:0 44px 0 14px;
  background:var(--surface);color:var(--text);
  border:1px solid var(--line-strong);border-radius:8px;
  font:inherit;font-size:15px;letter-spacing:.02em;
  transition:border-color .15s var(--ease),background-color .15s var(--ease);
}
input::placeholder{color:var(--text-3)}
input[type=password]:hover,input[type=text]:hover{border-color:var(--text-3)}
input[aria-invalid=true]{border-color:var(--danger)}
.eye{
  position:absolute;top:0;right:0;width:44px;height:44px;
  display:grid;place-items:center;
  background:transparent;border:0;border-radius:8px;color:var(--text-3);cursor:pointer;
  transition:color .15s var(--ease);
}
.eye:hover{color:var(--text)}
.eye svg{width:18px;height:18px;fill:none;stroke:currentColor;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}
.eye .off{display:none}
.eye[aria-pressed=true] .on{display:none}
.eye[aria-pressed=true] .off{display:block}
.remember{display:flex;align-items:center;gap:10px;margin:16px 0 20px;color:var(--text-2);font-size:13px;cursor:pointer;user-select:none}
.remember input{
  appearance:none;-webkit-appearance:none;flex:0 0 16px;width:16px;height:16px;margin:0;
  border:1px solid var(--line-strong);border-radius:4px;background:var(--surface);cursor:pointer;
  transition:background-color .15s var(--ease),border-color .15s var(--ease);
}
.remember input:hover{border-color:var(--text-3)}
.remember input:checked{
  background:var(--accent) url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16' fill='none' stroke='%230a1020' stroke-width='2.2' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='M3.5 8.5l3 3 6-6.5'/%3E%3C/svg%3E") center/12px no-repeat;
  border-color:var(--accent);
}
button.go{
  height:44px;border:0;border-radius:8px;
  background:var(--accent);color:var(--accent-ink);
  font:inherit;font-size:15px;font-weight:600;cursor:pointer;
  transition:background-color .15s var(--ease),opacity .15s var(--ease),transform .1s var(--ease);
}
button.go:hover{background:var(--accent-hover)}
button.go:active{transform:scale(.985)}
button.go:disabled{opacity:.65;cursor:progress;background:var(--accent)}
#err{min-height:20px;margin:12px 0 0;font-size:13px;color:var(--danger)}
@media (prefers-reduced-motion:reduce){*{transition-duration:.01ms!important}}
</style></head><body>
<form id="f">
<label class="field" for="pw">Password</label>
<div class="pw">
<input id="pw" type="password" autocomplete="current-password" autocapitalize="off" spellcheck="false" autofocus required aria-describedby="err">
<button class="eye" id="eye" type="button" aria-label="Show password" aria-pressed="false">
<svg class="on" viewBox="0 0 24 24" aria-hidden="true"><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></svg>
<svg class="off" viewBox="0 0 24 24" aria-hidden="true"><path d="M10.6 5.1A10 10 0 0 1 12 5c6.4 0 10 7 10 7a17 17 0 0 1-3.1 4M6.6 6.6C3.6 8.4 2 12 2 12s3.6 7 10 7a9.7 9.7 0 0 0 4.4-1"/><path d="M9.9 9.9a3 3 0 0 0 4.2 4.2"/><path d="M3 3l18 18"/></svg>
</button>
</div>
<label class="remember"><input id="rm" type="checkbox"> Remember this device</label>
<button class="go" id="go" type="submit">Enter</button>
<p id="err" role="alert"></p>
</form>
<script>
const ITER=${ITER}, SALT="${b64(salt)}", IV="${b64(iv)}", CT="${b64(ct)}", LS="k3817";
const $=id=>document.getElementById(id);
const u8=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
async function open(key){
  const buf=await crypto.subtle.decrypt({name:"AES-GCM",iv:u8(IV)},key,u8(CT));
  const html=new TextDecoder().decode(buf);
  document.open();document.write(html);document.close();
}
async function keyFromPw(pw){
  const base=await crypto.subtle.importKey("raw",new TextEncoder().encode(pw),"PBKDF2",false,["deriveKey"]);
  return crypto.subtle.deriveKey({name:"PBKDF2",salt:u8(SALT),iterations:ITER,hash:"SHA-256"},base,{name:"AES-GCM",length:256},true,["decrypt"]);
}
window.addEventListener("load",async()=>{
  try{
    const saved=localStorage.getItem(LS);
    if(saved){
      const k=await crypto.subtle.importKey("raw",u8(saved),"AES-GCM",false,["decrypt"]);
      await open(k);return;
    }
  }catch(e){try{localStorage.removeItem(LS)}catch(_){}}
  document.documentElement.className="";
  const pw=$("pw"); if(pw) pw.focus();
});
$("eye").addEventListener("click",()=>{
  const eye=$("eye"),pw=$("pw"),show=pw.type==="password";
  pw.type=show?"text":"password";
  eye.setAttribute("aria-pressed",String(show));
  eye.setAttribute("aria-label",show?"Hide password":"Show password");
  pw.focus();
});
$("pw").addEventListener("input",()=>{$("pw").removeAttribute("aria-invalid");$("err").textContent=""});
$("f").addEventListener("submit",async e=>{
  e.preventDefault();
  const go=$("go"),err=$("err"),pw=$("pw");
  go.disabled=true;go.textContent="Checking…";err.textContent="";pw.removeAttribute("aria-invalid");
  try{
    const k=await keyFromPw(pw.value);
    const raw=new Uint8Array(await crypto.subtle.exportKey("raw",k));
    await crypto.subtle.decrypt({name:"AES-GCM",iv:u8(IV)},k,u8(CT)); // throws if wrong
    if($("rm").checked){
      try{localStorage.setItem(LS,btoa(String.fromCharCode(...raw)))}catch(_){}
    }
    await open(k);
  }catch(_){
    err.textContent="Wrong password. Try again.";
    pw.setAttribute("aria-invalid","true");
    go.disabled=false;go.textContent="Enter";
    pw.focus();pw.select();
  }
});
</script></body></html>`;

mkdirSync("dist", { recursive: true });
writeFileSync("dist/index.html", page);
console.log("built dist/index.html", page.length, "bytes");
