// Redeploy after adding Cloudflare secrets
const PASSWORD_ITERATIONS = 100000;
const SESSION_SECONDS = 60 * 60 * 24 * 7;

function json(data, status = 200, headers = {}) {
  return Response.json(data, { status, headers });
}

function constantTimeEqual(a, b) {
  const x = new TextEncoder().encode(String(a));
  const y = new TextEncoder().encode(String(b));
  let diff = x.length ^ y.length;
  const max = Math.max(x.length, y.length);

  for (let i = 0; i < max; i++) {
    diff |= (x[i] || 0) ^ (y[i] || 0);
  }
  return diff === 0;
}

function toBase64(bytes) {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function fromBase64(value) {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(base64);
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

function hex(bytes) {
  return Array.from(bytes)
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));

  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits({
    name: "PBKDF2",
    salt,
    iterations: PASSWORD_ITERATIONS,
    hash: "SHA-256"
  }, key, 256);

  return `pbkdf2$${PASSWORD_ITERATIONS}$${hex(salt)}$${hex(new Uint8Array(bits))}`;
}

async function verifyPassword(password, stored) {
  try {
    const [algorithm, iterationsText, saltHex, hashHex] = stored.split("$");

    if (algorithm !== "pbkdf2") return false;

    const iterations = Number(iterationsText);
    if (!Number.isInteger(iterations) || iterations < 100000 || iterations > 1000000) {
      return false;
    }

    const salt = new Uint8Array(
      saltHex.match(/.{2}/g).map(x => parseInt(x, 16))
    );

    const key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(password),
      "PBKDF2",
      false,
      ["deriveBits"]
    );

    const bits = await crypto.subtle.deriveBits({
      name: "PBKDF2",
      salt,
      iterations,
      hash: "SHA-256"
    }, key, 256);

    return constantTimeEqual(hex(new Uint8Array(bits)), hashHex);
  } catch {
    return false;
  }
}

async function signSession(payload, secret) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const body = toBase64(new TextEncoder().encode(JSON.stringify(payload)));
  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(body)
  );

  return body + "." + toBase64(new Uint8Array(signature));
}

async function readSession(request, secret) {
  try {
    const cookie = request.headers.get("Cookie") || "";
    const match = cookie.match(/(?:^|;\s*)kb_session=([^;]+)/);
    if (!match) return null;

    const parts = match[1].split(".");
    if (parts.length !== 2) return null;

    const key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(secret),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["verify"]
    );

    const valid = await crypto.subtle.verify(
      "HMAC",
      key,
      fromBase64(parts[1]),
      new TextEncoder().encode(parts[0])
    );

    if (!valid) return null;

    const payload = JSON.parse(
      new TextDecoder().decode(fromBase64(parts[0]))
    );

    if (!payload.id || payload.exp < Math.floor(Date.now() / 1000)) {
      return null;
    }

    return payload;
  } catch {
    return null;
  }
}

function sessionCookie(token) {
  return `kb_session=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${SESSION_SECONDS}`;
}

function clearCookie() {
  return "kb_session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0";
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    if (path.startsWith("/api/") && method !== "GET" && method !== "POST") {
      return json({ success: false, error: "Method not allowed" }, 405);
    }

    if (path.startsWith("/api/") && !env.SESSION_SECRET) {
      return json({ success: false, error: "Server configuration error" }, 500);
    }

    if (path.startsWith("/api/") && env.SESSION_SECRET.length < 32) {
      return json({ success: false, error: "Session secret must be at least 32 characters" }, 500);
    }

    if (path === "/api/status" && method === "GET") {
      try {
        await env.MY_DB.prepare("SELECT 1").first();
        return json({
          success: true,
          platform: "KAR BAZAR",
          database: "connected"
        });
      } catch {
        return json({ success: false, database: "error" }, 500);
      }
    }

    // One-time owner account setup
    if (path === "/api/owner/setup" && method === "POST") {
      try {
        if (!env.OWNER_SETUP_KEY || !env.OWNER_EMAIL) {
          return json({ success: false, error: "Owner setup is not configured" }, 500);
        }

        const data = await request.json();

        if (!constantTimeEqual(data.setup_key || "", env.OWNER_SETUP_KEY)) {
          return json({ success: false, error: "Invalid setup key" }, 403);
        }

        const name = String(data.full_name || "").trim();
        const email = String(data.email || "").trim().toLowerCase();
        const password = String(data.password || "");

        if (!name || email !== env.OWNER_EMAIL.trim().toLowerCase() ||
            password.length < 12) {
          return json({
            success: false,
            error: "Use the configured owner email and a password of at least 12 characters"
          }, 400);
        }

        const id = crypto.randomUUID();
        const passwordHash = await hashPassword(password);

        const result = await env.MY_DB.prepare(`
          INSERT INTO users
          (id, full_name, email, password_hash, role, status)
          SELECT ?, ?, ?, ?, 'owner', 'active'
          WHERE NOT EXISTS (
            SELECT 1 FROM users WHERE role = 'owner'
          )
        `).bind(id, name, email, passwordHash).run();

        if (!result.meta || result.meta.changes !== 1) {
          return json({ success: false, error: "Owner account already exists" }, 409);
        }

        return json({
          success: true,
          message: "Owner account created. You can now log in."
        }, 201);
      } catch {
        return json({ success: false, error: "Owner setup failed" }, 400);
      }
    }

    // Customer registration
    if (path === "/api/register" && method === "POST") {
      try {
        const data = await request.json();
        const name = String(data.full_name || "").trim();
        const email = String(data.email || "").trim().toLowerCase();
        const mobile = String(data.mobile || "").trim();
        const password = String(data.password || "");

        if (!name || (!email && !mobile) || password.length < 8) {
          return json({ success: false, error: "Invalid registration data" }, 400);
        }

        const id = crypto.randomUUID();
        const passwordHash = await hashPassword(password);

        await env.MY_DB.prepare(`
          INSERT INTO users
          (id, full_name, email, mobile, password_hash, role)
          VALUES (?, ?, ?, ?, ?, 'customer')
        `).bind(id, name, email || null, mobile || null, passwordHash).run();

        return json({ success: true, message: "Account created" }, 201);
      } catch {
        return json({
          success: false,
          error: "Registration failed. Email or mobile may already be used."
        }, 400);
      }
    }

    // Login with email or mobile and password
    if (path === "/api/login" && method === "POST") {
      try {
        const data = await request.json();
        const identifier = String(data.identifier || "").trim();
        const password = String(data.password || "");

        if (!identifier || !password) {
          return json({ success: false, error: "Enter login details" }, 400);
        }

        const user = await env.MY_DB.prepare(`
          SELECT id, full_name, email, mobile, password_hash, role, status
          FROM users
          WHERE lower(email) = lower(?) OR mobile = ?
          LIMIT 1
        `).bind(identifier, identifier).first();

        if (!user || user.status !== "active" ||
            !(await verifyPassword(password, user.password_hash))) {
          return json({ success: false, error: "Invalid login details" }, 401);
        }

        const token = await signSession({
          id: user.id,
          role: user.role,
          exp: Math.floor(Date.now() / 1000) + SESSION_SECONDS
        }, env.SESSION_SECRET);

        return json({
          success: true,
          user: {
            id: user.id,
            full_name: user.full_name,
            email: user.email,
            role: user.role
          }
        }, 200, {
          "Set-Cookie": sessionCookie(token)
        });
      } catch {
        return json({ success: false, error: "Login failed" }, 400);
      }
    }

    // Current logged-in account
    if (path === "/api/me" && method === "GET") {
      const session = await readSession(request, env.SESSION_SECRET);
      if (!session) {
        return json({ success: false, error: "Not logged in" }, 401);
      }

      const user = await env.MY_DB.prepare(`
        SELECT id, full_name, email, mobile, role, status
        FROM users WHERE id = ? LIMIT 1
      `).bind(session.id).first();

      if (!user || user.status !== "active" || user.role !== session.role) {
        return json({ success: false, error: "Session invalid" }, 401, {
          "Set-Cookie": clearCookie()
        });
      }

      return json({
        success: true,
        user: {
          id: user.id,
          full_name: user.full_name,
          email: user.email,
          mobile: user.mobile,
          role: user.role
        }
      });
    }

    // Logout
    if (path === "/api/logout" && method === "POST") {
      return json({ success: true }, 200, {
        "Set-Cookie": clearCookie()
      });
    }

    if (path.startsWith("/api/")) {
      return json({ success: false, error: "API route not found" }, 404);
    }

    return env.ASSETS.fetch(request);
  }
};
