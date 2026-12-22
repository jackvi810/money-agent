// Money Agent: Worker phục vụ API (/api/*); trang web tĩnh nằm trong thư mục public/.
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/api/health") {
      return Response.json({ ok: true, app: "money-agent" });
    }
    return env.ASSETS.fetch(request);
  },
};
