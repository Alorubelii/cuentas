/*
  La lista de Manuel — servidor de avisos (Cloudflare Worker)

  Qué hace:
   - Guarda en KV las suscripciones de notificaciones de cada persona que puede editar.
   - Cuando alguien añade una cosa, manda un aviso a los demás editores de esa lista.
   - Solo acepta peticiones de usuarios con sesión de Firebase en el proyecto lista-manuel,
     y comprueba en Firestore (con la sesión del propio usuario) que es editor de la lista.
   - Las claves VAPID se generan solas la primera vez y se guardan en KV: no hay que pegar ninguna clave.

  Necesita: un espacio KV enlazado con el nombre SUBS.
*/

const PROJECT = "lista-manuel";
const ORIGINS = ["https://alorubelii.github.io", "https://lista.test"];
const APP_URL = "https://alorubelii.github.io/cuentas/lista-manuel/";
const JWKS_URL = "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com";

const te = new TextEncoder();

/* ---------- utilidades ---------- */
const b64u = (buf) => {
  const b = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let s = "";
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};
const unb64u = (s) => {
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
};
const concat = (...arrs) => {
  const len = arrs.reduce((n, a) => n + a.length, 0);
  const out = new Uint8Array(len);
  let o = 0;
  for (const a of arrs) { out.set(a, o); o += a.length; }
  return out;
};

function cors(req) {
  const o = req.headers.get("Origin") || "";
  return {
    "Access-Control-Allow-Origin": ORIGINS.includes(o) ? o : ORIGINS[0],
    "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Access-Control-Max-Age": "86400",
    "Vary": "Origin",
  };
}
const json = (req, data, status = 200) =>
  new Response(JSON.stringify(data), { status, headers: { "Content-Type": "application/json", ...cors(req) } });

/* ---------- claves VAPID (se crean solas) ---------- */
let vapidCache = null;
export async function getVapid(env) {
  if (vapidCache) return vapidCache;
  let stored = await env.SUBS.get("vapid", "json");
  if (!stored) {
    const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
    const jwk = await crypto.subtle.exportKey("jwk", kp.privateKey);
    const pub = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
    stored = { jwk, pub: b64u(pub) };
    await env.SUBS.put("vapid", JSON.stringify(stored));
  }
  const key = await crypto.subtle.importKey("jwk", stored.jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  vapidCache = { key, pub: stored.pub };
  return vapidCache;
}

async function vapidHeader(endpoint, vapid) {
  const aud = new URL(endpoint).origin;
  const header = b64u(te.encode(JSON.stringify({ typ: "JWT", alg: "ES256" })));
  const claims = b64u(te.encode(JSON.stringify({ aud, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: "https://alorubelii.github.io" })));
  const data = `${header}.${claims}`;
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, vapid.key, te.encode(data)));
  return `vapid t=${data}.${b64u(sig)}, k=${vapid.pub}`;
}

/* ---------- cifrado del mensaje (RFC 8291, aes128gcm) ---------- */
async function hmac(key, data) {
  const k = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, data));
}
const hkdfExpand = async (prk, info, len) => (await hmac(prk, concat(info, new Uint8Array([1])))).slice(0, len);

export async function encryptPayload(sub, payload, fixed) {
  const uaPublic = unb64u(sub.keys.p256dh);
  const authSecret = unb64u(sub.keys.auth);
  const local = fixed?.local || await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const asPublic = new Uint8Array(await crypto.subtle.exportKey("raw", local.publicKey));
  const uaKey = await crypto.subtle.importKey("raw", uaPublic, { name: "ECDH", namedCurve: "P-256" }, false, []);
  const ecdh = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: uaKey }, local.privateKey, 256));

  const prkKey = await hmac(authSecret, ecdh);
  const ikm = await hkdfExpand(prkKey, concat(te.encode("WebPush: info\0"), uaPublic, asPublic), 32);
  const salt = fixed?.salt || crypto.getRandomValues(new Uint8Array(16));
  const prk = await hmac(salt, ikm);
  const cek = await hkdfExpand(prk, te.encode("Content-Encoding: aes128gcm\0"), 16);
  const nonce = await hkdfExpand(prk, te.encode("Content-Encoding: nonce\0"), 12);

  const key = await crypto.subtle.importKey("raw", cek, "AES-GCM", false, ["encrypt"]);
  const plain = concat(te.encode(payload), new Uint8Array([2]));
  const cipher = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, key, plain));

  const rs = new Uint8Array([0, 0, 16, 0]); // 4096
  return concat(salt, rs, new Uint8Array([asPublic.length]), asPublic, cipher);
}

async function sendPush(sub, payload, vapid) {
  const body = await encryptPayload(sub, payload);
  return fetch(sub.endpoint, {
    method: "POST",
    headers: {
      "Authorization": await vapidHeader(sub.endpoint, vapid),
      "Content-Encoding": "aes128gcm",
      "Content-Type": "application/octet-stream",
      "TTL": "86400",
      "Urgency": "normal",
    },
    body,
  });
}

/* ---------- comprobar la sesión de Firebase ---------- */
let jwks = null, jwksAt = 0;
async function verifyIdToken(token) {
  if (typeof token !== "string" || token.split(".").length !== 3) throw new Error("token");
  const [h, p, s] = token.split(".");
  const header = JSON.parse(new TextDecoder().decode(unb64u(h)));
  const claims = JSON.parse(new TextDecoder().decode(unb64u(p)));
  if (header.alg !== "RS256") throw new Error("alg");
  if (!jwks || Date.now() - jwksAt > 3600e3) { jwks = (await (await fetch(JWKS_URL)).json()).keys; jwksAt = Date.now(); }
  const jwk = jwks.find((k) => k.kid === header.kid);
  if (!jwk) throw new Error("kid");
  const key = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
  const ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, unb64u(s), te.encode(`${h}.${p}`));
  const now = Math.floor(Date.now() / 1000);
  if (!ok || claims.aud !== PROJECT || claims.iss !== `https://securetoken.google.com/${PROJECT}` || claims.exp < now || claims.iat > now + 300) throw new Error("claims");
  if (!claims.email) throw new Error("email");
  return { email: String(claims.email).toLowerCase(), name: claims.name || "" };
}

async function readList(listId, token) {
  if (!/^[A-Za-z0-9]{20}$/.test(listId)) throw new Error("list");
  const r = await fetch(`https://firestore.googleapis.com/v1/projects/${PROJECT}/databases/(default)/documents/listas/${listId}`,
    { headers: { Authorization: `Bearer ${token}` } });
  if (!r.ok) throw new Error("forbidden");
  const d = await r.json();
  return (d.fields?.editores?.arrayValue?.values || []).map((v) => String(v.stringValue || "").toLowerCase());
}

/* ---------- servidor ---------- */
export default {
  async fetch(req, env) {
    if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: cors(req) });
    const path = new URL(req.url).pathname;
    try {
      if (req.method === "GET" && path === "/vapid") return json(req, { key: (await getVapid(env)).pub });
      if (req.method !== "POST") return json(req, { error: "not found" }, 404);
      const body = await req.json();
      const user = await verifyIdToken(body.idToken);
      const kSub = `sub:${user.email}`;

      if (path === "/subscribe") {
        const s = body.sub;
        if (!s || typeof s.endpoint !== "string" || !/^https:\/\//.test(s.endpoint) || !s.keys?.p256dh || !s.keys?.auth) return json(req, { error: "sub" }, 400);
        const list = ((await env.SUBS.get(kSub, "json")) || []).filter((x) => x.endpoint !== s.endpoint);
        list.unshift({ endpoint: s.endpoint, keys: { p256dh: s.keys.p256dh, auth: s.keys.auth } });
        await env.SUBS.put(kSub, JSON.stringify(list.slice(0, 5)));
        return json(req, { ok: true });
      }
      if (path === "/unsubscribe") {
        const list = ((await env.SUBS.get(kSub, "json")) || []).filter((x) => x.endpoint !== body.endpoint);
        await env.SUBS.put(kSub, JSON.stringify(list));
        return json(req, { ok: true });
      }
      if (path === "/notify") {
        const editores = await readList(body.listId, body.idToken);
        if (!editores.includes(user.email)) return json(req, { error: "forbidden" }, 403);
        const who = String(body.actor || user.name || user.email.split("@")[0]).slice(0, 30);
        const item = String(body.item || "").slice(0, 80);
        if (!item) return json(req, { error: "item" }, 400);
        const payload = JSON.stringify({ title: "La lista de Manuel", body: `${who} ha añadido «${item}»`, url: APP_URL });
        const vapid = await getVapid(env);
        let sent = 0;
        for (const email of editores) {
          if (email === user.email) continue;
          const subs = (await env.SUBS.get(`sub:${email}`, "json")) || [];
          const keep = [];
          for (const s of subs) {
            try {
              const r = await sendPush(s, payload, vapid);
              if (r.status === 404 || r.status === 410) continue; // suscripción caducada
              keep.push(s);
              if (r.ok) sent++;
            } catch { keep.push(s); }
          }
          if (keep.length !== subs.length) await env.SUBS.put(`sub:${email}`, JSON.stringify(keep));
        }
        return json(req, { ok: true, sent });
      }
      return json(req, { error: "not found" }, 404);
    } catch (e) {
      return json(req, { error: "unauthorized" }, 401);
    }
  },
};
