// 处理全局配置（壁纸、主题）的后端接口
const MAX_BODY_BYTES = 100 * 1024; // 限制单次配置最大 100KB，防止恶意塞爆 KV

function jsonResponse(payload, status = 200) {
    return new Response(JSON.stringify(payload), {
        status,
        headers: {
            "Content-Type": "application/json; charset=utf-8",
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store"
        }
    });
}

function isSafeHttpUrl(raw) {
    if (typeof raw !== "string" || !raw.trim()) return true; // 允许空字符串（表示清除壁纸）
    try {
        const parsed = new URL(raw.trim());
        return parsed.protocol === "http:" || parsed.protocol === "https:";
    } catch {
        return false;
    }
}

function getBearerToken(request) {
    const auth = request.headers.get("Authorization") || "";
    const match = auth.match(/^Bearer\s+(.+)$/i);
    return match ? match[1].trim() : "";
}

// 使用常数时间对比，降低时序猜解风险
function timingSafeEqual(a, b) {
    if (typeof a !== "string" || typeof b !== "string") return false;
    const len = Math.max(a.length, b.length);
    let diff = a.length ^ b.length;
    for (let i = 0; i < len; i++) {
        const ca = i < a.length ? a.charCodeAt(i) : 0;
        const cb = i < b.length ? b.charCodeAt(i) : 0;
        diff |= ca ^ cb;
    }
    return diff === 0;
}

export async function onRequest(context) {
    const { request, env } = context;

    if (!env?.NAV_DB) {
        return jsonResponse({ success: false, message: "KV namespace NAV_DB not bound" }, 500);
    }

    // 1. 公开只读：无需账号即可获取全局配置
    if (request.method === "GET") {
        try {
            const data = await env.NAV_DB.get("site_config");
            return new Response(data || "{}", {
                status: 200,
                headers: {
                    "Content-Type": "application/json; charset=utf-8",
                    "X-Content-Type-Options": "nosniff"
                }
            });
        } catch (error) {
            return jsonResponse({ success: false, message: "读取配置失败" }, 500);
        }
    }

    // 2. 写入配置：必须提供正确的服务端环境变量令牌（ADMIN_TOKEN）
    if (request.method === "POST") {
        const expectedToken = (env.ADMIN_TOKEN || "").trim();
        if (!expectedToken) {
            return jsonResponse({ success: false, message: "服务端未配置 ADMIN_TOKEN" }, 503);
        }

        const token = getBearerToken(request);
        if (!token || !timingSafeEqual(token, expectedToken)) {
            return jsonResponse({ success: false, message: "未授权：请先登录并配置有效令牌" }, 401);
        }

        const contentLength = Number(request.headers.get("Content-Length") || 0);
        if (contentLength > MAX_BODY_BYTES) {
            return jsonResponse({ success: false, message: "配置体积超出限制" }, 413);
        }

        try {
            const rawText = await request.text();
            if (new TextEncoder().encode(rawText).length > MAX_BODY_BYTES) {
                return jsonResponse({ success: false, message: "配置体积超出限制" }, 413);
            }

            let parsed;
            try {
                parsed = JSON.parse(rawText);
            } catch {
                return jsonResponse({ success: false, message: "请求体必须是合法 JSON" }, 400);
            }

            if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
                return jsonResponse({ success: false, message: "配置格式无效" }, 400);
            }

            // 若包含 wallpaper 字段，校验仅允许 http/https 或空字符串
            if ("wallpaper" in parsed && !isSafeHttpUrl(parsed.wallpaper)) {
                return jsonResponse({ success: false, message: "壁纸链接仅支持 http/https" }, 400);
            }

            await env.NAV_DB.put("site_config", JSON.stringify(parsed));
            return jsonResponse({ success: true });
        } catch (error) {
            return jsonResponse({ success: false, message: "保存配置失败" }, 500);
        }
    }

    return new Response("Method not allowed", {
        status: 405,
        headers: { "Allow": "GET, POST" }
    });
}