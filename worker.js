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
          platform: "KAR BAZAR",
          database: "error"
        }, { status: 500 });
      }
    }

    return env.ASSETS.fetch(request);
  }
};
