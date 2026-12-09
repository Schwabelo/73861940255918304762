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
<title>3817</title>
<link rel="icon" type="image/svg+xml" href="${icon}">
<style>
html,body{height:100%;margin:0}
body{background:#0B1020;color:#fff;font-family:Verdana,Geneva,Tahoma,sans-serif;display:flex;align-items:center;justify-content:center}
form{display:flex;flex-direction:column;gap:14px;width:min(320px,88vw)}
input[type=password]{padding:12px;border-radius:8px;border:1px solid #3a4470;background:#111936;color:#fff;font-size:16px}
button{padding:12px;border:0;border-radius:8px;background:#4285F4;color:#fff;font-size:16px;font-weight:bold}
button:disabled{opacity:.6}
label{font-size:14px;display:flex;gap:8px;align-items:center}
#err{color:#ff7b7b;font-size:14px;min-height:18px}
</style></head><body>
<form id="f" autocomplete="off">
<input id="pw" type="password" placeholder="Password" autofocus>
<label><input id="rm" type="checkbox"> Remember this device</label>
<button id="go" type="submit">Enter</button>
<div id="err"></div>
</form>
<script>
const ITER=${ITER}, SALT="${b64(salt)}", IV="${b64(iv)}", CT="${b64(ct)}", LS="k3817";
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
});
document.getElementById("f").addEventListener("submit",async e=>{
  e.preventDefault();
  const go=document.getElementById("go"),err=document.getElementById("err");
  go.disabled=true;err.textContent="";
  try{
    const k=await keyFromPw(document.getElementById("pw").value);
    const raw=new Uint8Array(await crypto.subtle.exportKey("raw",k));
    await crypto.subtle.decrypt({name:"AES-GCM",iv:u8(IV)},k,u8(CT)); // throws if wrong
    if(document.getElementById("rm").checked){
      try{localStorage.setItem(LS,btoa(String.fromCharCode(...raw)))}catch(_){}
    }
    await open(k);
  }catch(_){err.textContent="Wrong password";go.disabled=false;}
});
</script></body></html>`;

mkdirSync("dist", { recursive: true });
writeFileSync("dist/index.html", page);
writeFileSync("dist/test.html", "<!doctype html><title>test</title><h1>test ok</h1>");
console.log("built dist/index.html", page.length, "bytes");
