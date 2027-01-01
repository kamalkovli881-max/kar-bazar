export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/api/status") {
      return Response.json({
        success: true,
        platform: "KAR BAZAR",
        database: "ready"
      });
    }

    return env.ASSETS.fetch(request);
  }
};
