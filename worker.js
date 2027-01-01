async function hashPassword(password) {
  const encoder = new TextEncoder();
  const salt = crypto.getRandomValues(new Uint8Array(16));

  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits({
    name: "PBKDF2",
    salt,
    iterations: 100000,
    hash: "SHA-256"
  }, key, 256);

  const hex = bytes =>
    Array.from(bytes).map(b =>
      b.toString(16).padStart(2, "0")
    ).join("");

  return hex(salt) + ":" + hex(new Uint8Array(bits));
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/api/status") {
      try {
        await env.MY_DB.prepare("SELECT 1").first();

        return Response.json({
          success: true,
          platform: "KAR BAZAR",
          database: "connected"
        });
      } catch {
        return Response.json({
          success: false,
          database: "error"
        }, { status: 500 });
      }
    }

    if (url.pathname === "/api/register") {
      if (request.method !== "POST") {
        return Response.json(
          { error: "Method not allowed" },
          { status: 405 }
        );
      }

      try {
        const data = await request.json();

        const name = String(data.full_name || "").trim();
        const email = String(data.email || "").trim().toLowerCase();
        const mobile = String(data.mobile || "").trim();
        const password = String(data.password || "");

        if (
          !name ||
          (!email && !mobile) ||
          password.length < 8
        ) {
          return Response.json(
            { error: "Invalid registration data" },
            { status: 400 }
          );
        }

        const id = crypto.randomUUID();
        const password_hash = await hashPassword(password);

        await env.MY_DB.prepare(`
          INSERT INTO users
          (id, full_name, email, mobile, password_hash, role)
          VALUES (?, ?, ?, ?, ?, 'customer')
        `).bind(
          id,
          name,
          email || null,
          mobile || null,
          password_hash
        ).run();

        return Response.json({
          success: true,
          message: "Account created"
        }, { status: 201 });

      } catch {
        return Response.json({
          success: false,
          error: "Registration failed. Check your details."
        }, { status: 400 });
      }
    }

    return env.ASSETS.fetch(request);
  }
};
