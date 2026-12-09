// 运行在 Cloudflare Pages Functions 上的边缘后端代码

const JSON_HEADERS = {
  "Content-Type": "application/json; charset=utf-8",
};

function jsonResponse(payload, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      ...JSON_HEADERS,
      ...extraHeaders,
    },
  });
}

function getBearerToken(request) {
  const authHeader = request.headers.get("Authorization") || "";
  const match = authHeader.match(/^Bearer\s+(.+)$/i);
  return match ? match[1].trim() : "";
}

export async function onRequest(context) {
  const { request, env } = context;
  const method = request.method.toUpperCase();

  // 基础环境检查
  if (!env.NAV_DB) {
    return jsonResponse(
      { success: false, message: "服务端未绑定 KV 命名空间 NAV_DB" },
      500
    );
  }

  // 1. GET：获取自定义链接列表
  if (method === "GET") {
    try {
      const raw = await env.NAV_DB.get("custom_links");
      const data = raw ? JSON.parse(raw) : [];
      const safeLinks = Array.isArray(data) ? data : [];

      return jsonResponse(safeLinks, 200, {
        "Cache-Control": "no-store",
      });
    } catch (error) {
      return jsonResponse(
        { success: false, message: "读取链接数据失败" },
        500,
        { "Cache-Control": "no-store" }
      );
    }
  }

  // 2. POST：保存自定义链接列表（需鉴权 + 数据校验）
  if (method === "POST") {
    if (!env.ADMIN_TOKEN) {
      return jsonResponse(
        { success: false, message: "服务端未配置 ADMIN_TOKEN" },
        500
      );
    }

    const token = getBearerToken(request);
    if (!token || token !== env.ADMIN_TOKEN) {
      return jsonResponse(
        { success: false, message: "未授权：管理员令牌无效或缺失" },
        401
      );
    }

    let parsed;
    try {
      const bodyText = await request.text();
      if (!bodyText.trim()) {
        return jsonResponse(
          { success: false, message: "请求体不能为空" },
          400
        );
      }
      parsed = JSON.parse(bodyText);
    } catch (error) {
      return jsonResponse(
        { success: false, message: "请求体不是合法的 JSON 格式" },
        400
      );
    }

    // 校验是否为链接数组；如需更严格可进一步校验每项的 title / url 字段
    if (!Array.isArray(parsed)) {
      return jsonResponse(
        { success: false, message: "数据格式错误：链接列表必须为数组" },
        400
      );
    }

    try {
      await env.NAV_DB.put("custom_links", JSON.stringify(parsed));
      return jsonResponse({
        success: true,
        message: "保存成功",
        count: parsed.length,
      });
    } catch (error) {
      return jsonResponse(
        { success: false, message: "写入 KV 数据库失败" },
        500
      );
    }
  }

  // 3. 其他请求方法
  return jsonResponse(
    { success: false, message: "Method not allowed" },
    405,
    { Allow: "GET, POST" }
  );
}