import { createSessionToken, getCookie, timingSafeStringEqual, verifySessionToken } from "./auth";
import { generateAltchaChallenge, verifyAltchaPayload } from "./altcha";

export interface Env {
  DB: D1Database;
  ASSETS: Fetcher;
  ADMIN_PASSWORD: string;
  SESSION_SECRET?: string;
}

interface NoticeAction {
  id: string;
  label: string;
  style?: "primary" | "secondary" | "destructive";
  action_type: "open_url" | "run_update" | "open_app" | "dismiss";
  action_value?: string;
}

interface NoticeRow {
  id: string;
  title: string;
  markdown_body: string;
  image_url: string;
  actions_json: string;
  target_type: "all" | "not_clicked" | "clicked_action" | "test_device";
  target_notice_id: string;
  target_action_id: string;
  test_device_id: string;
  os_type: "all" | "arch" | "debian";
  version_rule: "all" | "lte" | "neq" | "eq";
  target_version: string;
  branch: string;
  active: number;
  created_at: number;
  expires_at: number | null;
}

function compareVersions(a: string, b: string): number {
  const pa = a.split(/[^0-9]+/).filter(Boolean).map(Number);
  const pb = b.split(/[^0-9]+/).filter(Boolean).map(Number);
  const len = Math.max(pa.length, pb.length);
  for (let i = 0; i < len; i++) {
    const va = pa[i] ?? 0;
    const vb = pb[i] ?? 0;
    if (va < vb) return -1;
    if (va > vb) return 1;
  }
  return 0;
}

function matchesVersion(osVersion: string, rule: string, target: string): boolean {
  if (!rule || rule === "all" || !target) return true;
  if (!osVersion) return false;
  if (rule === "lte") return compareVersions(osVersion, target) <= 0;
  if (rule === "neq") return osVersion !== target && compareVersions(osVersion, target) !== 0;
  if (rule === "eq") return osVersion === target || compareVersions(osVersion, target) === 0;
  return true;
}

function json(data: unknown, status = 200, extraHeaders?: Record<string, string>): Response {
  const headers = new Headers({
    "Content-Type": "application/json; charset=utf-8",
    ...extraHeaders,
  });
  return new Response(JSON.stringify(data), { status, headers });
}

function getSecret(env: Env): string {
  return env.SESSION_SECRET || env.ADMIN_PASSWORD || "";
}

async function isAuthenticated(request: Request, env: Env): Promise<boolean> {
  const token = getCookie(request, "auth_session");
  return verifySessionToken(token, getSecret(env));
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const { pathname } = url;

    // ── Public Auth Endpoints ───────────────────────────────────────────────
    if (pathname === "/api/altcha" && request.method === "GET") {
      const secret = getSecret(env);
      if (!secret) return json({ error: "SESSION_SECRET or ADMIN_PASSWORD not configured" }, 500);
      const challenge = await generateAltchaChallenge(secret);
      return json(challenge, 200, { "Cache-Control": "no-store" });
    }

    if (pathname === "/api/login" && request.method === "POST") {
      const body = (await request.json().catch(() => null)) as { password?: string; altchaToken?: string } | null;
      if (!body?.altchaToken || !body?.password) {
        return json({ error: "Verificación y contraseña requeridas" }, 400);
      }
      const secret = getSecret(env);
      const altchaRes = await verifyAltchaPayload(body.altchaToken, secret);
      if (!altchaRes.verified) {
        return json({ error: `Verificación fallada: ${altchaRes.reason}` }, 403);
      }
      if (!env.ADMIN_PASSWORD || !(await timingSafeStringEqual(body.password, env.ADMIN_PASSWORD))) {
        return json({ error: "Credenciales incorrectas" }, 401);
      }
      const token = await createSessionToken(secret);
      return json(
        { success: true },
        200,
        {
          "Set-Cookie": `auth_session=${encodeURIComponent(token)}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${60 * 60 * 24 * 7}`,
        }
      );
    }

    if (pathname === "/api/logout" && request.method === "POST") {
      return json(
        { success: true },
        200,
        { "Set-Cookie": "auth_session=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0" }
      );
    }

    // ── Public Pulsar OS Client Endpoints ───────────────────────────────────
    if (pathname === "/v1/notices/pending" && request.method === "GET") {
      const deviceId = (url.searchParams.get("device_id") || "").trim();
      const branch = (url.searchParams.get("branch") || "stable").trim();
      const osType = (url.searchParams.get("os_type") || "arch").trim().toLowerCase();
      const osVersion = (url.searchParams.get("version") || "").trim();
      if (!deviceId || deviceId.length < 8 || deviceId.length > 128) {
        return json({ error: "Valid device_id required" }, 400);
      }

      const now = Math.floor(Date.now() / 1000);
      const { results: notices } = await env.DB.prepare(
        `SELECT * FROM notices
         WHERE active = 1
           AND (expires_at IS NULL OR expires_at > ?)
           AND (branch = 'all' OR branch = ?)
           AND (os_type = 'all' OR os_type = ?)
         ORDER BY created_at DESC`
      )
        .bind(now, branch, osType)
        .all<NoticeRow>();

      const { results: devEvents } = await env.DB.prepare(
        `SELECT notice_id, event_type, action_id FROM notice_events WHERE device_id = ?`
      )
        .bind(deviceId)
        .all<{ notice_id: string; event_type: string; action_id: string }>();

      const handledNotices = new Set<string>();
      const clickedByNotice = new Map<string, Set<string>>();

      for (const ev of devEvents) {
        if (ev.event_type === "click" || ev.event_type === "dismiss") {
          handledNotices.add(ev.notice_id);
        }
        if (ev.event_type === "click") {
          if (!clickedByNotice.has(ev.notice_id)) clickedByNotice.set(ev.notice_id, new Set());
          clickedByNotice.get(ev.notice_id)!.add(ev.action_id);
        }
      }

      const pending = [];
      for (const n of notices) {
        if (handledNotices.has(n.id)) continue;

        if (!matchesVersion(osVersion, n.version_rule, n.target_version)) {
          continue;
        }

        if (n.target_type === "test_device") {
          if (!n.test_device_id || n.test_device_id !== deviceId) continue;
        } else if (n.target_type === "not_clicked" && n.target_notice_id) {
          const prevClicks = clickedByNotice.get(n.target_notice_id);
          if (n.target_action_id) {
            if (prevClicks?.has(n.target_action_id)) continue;
          } else if (prevClicks && prevClicks.size > 0) {
            continue;
          }
        } else if (n.target_type === "clicked_action" && n.target_notice_id) {
          const prevClicks = clickedByNotice.get(n.target_notice_id);
          if (n.target_action_id) {
            if (!prevClicks?.has(n.target_action_id)) continue;
          } else if (!prevClicks || prevClicks.size === 0) {
            continue;
          }
        }

        let actions: NoticeAction[] = [];
        try {
          actions = JSON.parse(n.actions_json || "[]");
        } catch {
          actions = [];
        }

        pending.push({
          id: n.id,
          title: n.title,
          markdown_body: n.markdown_body,
          image_url: n.image_url || "",
          actions,
          created_at: n.created_at,
        });
      }

      return json({ notices: pending }, 200, { "Cache-Control": "no-store" });
    }

    if (pathname === "/v1/notices/track" && request.method === "POST") {
      const body = (await request.json().catch(() => null)) as {
        device_id?: string;
        notice_id?: string;
        event_type?: string;
        action_id?: string;
        os_version?: string;
        branch?: string;
      } | null;

      const deviceId = (body?.device_id || "").trim();
      const noticeId = (body?.notice_id || "").trim();
      const eventType = (body?.event_type || "").trim();
      const actionId = (body?.action_id || "").trim();

      if (!deviceId || !noticeId || !["view", "click", "dismiss"].includes(eventType)) {
        return json({ error: "Invalid tracking payload" }, 400);
      }

      const now = Math.floor(Date.now() / 1000);
      await env.DB.prepare(
        `INSERT OR IGNORE INTO notice_events (notice_id, device_id, event_type, action_id, os_version, branch, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`
      )
        .bind(noticeId, deviceId, eventType, actionId, body?.os_version || "", body?.branch || "", now)
        .run();

      return json({ ok: true });
    }

    // ── Protected Admin API ─────────────────────────────────────────────────
    if (pathname.startsWith("/api/admin/")) {
      if (!(await isAuthenticated(request, env))) {
        return json({ error: "Unauthorized" }, 401);
      }

      if (pathname === "/api/admin/notices" && request.method === "GET") {
        const { results: notices } = await env.DB.prepare(
          `SELECT * FROM notices ORDER BY created_at DESC`
        ).all<NoticeRow>();

        const { results: counts } = await env.DB.prepare(
          `SELECT notice_id, event_type, action_id, COUNT(DISTINCT device_id) AS cnt
           FROM notice_events
           GROUP BY notice_id, event_type, action_id`
        ).all<{ notice_id: string; event_type: string; action_id: string; cnt: number }>();

        const { results: totalClickers } = await env.DB.prepare(
          `SELECT notice_id, COUNT(DISTINCT device_id) AS cnt
           FROM notice_events
           WHERE event_type = 'click'
           GROUP BY notice_id`
        ).all<{ notice_id: string; cnt: number }>();

        const clickerMap = new Map(totalClickers.map((r) => [r.notice_id, r.cnt]));
        const statsMap = new Map<
          string,
          { views: number; dismisses: number; unique_clickers: number; actions: Record<string, number> }
        >();

        for (const n of notices) {
          statsMap.set(n.id, {
            views: 0,
            dismisses: 0,
            unique_clickers: clickerMap.get(n.id) || 0,
            actions: {},
          });
        }

        for (const c of counts) {
          const st = statsMap.get(c.notice_id);
          if (!st) continue;
          if (c.event_type === "view") st.views += c.cnt;
          else if (c.event_type === "dismiss") st.dismisses += c.cnt;
          else if (c.event_type === "click") st.actions[c.action_id] = c.cnt;
        }

        const enriched = notices.map((n) => {
          const st = statsMap.get(n.id)!;
          return {
            ...n,
            actions: (() => {
              try {
                return JSON.parse(n.actions_json || "[]");
              } catch {
                return [];
              }
            })(),
            stats: {
              ...st,
              not_clicked: Math.max(0, st.views - st.unique_clickers),
            },
          };
        });

        return json({ notices: enriched });
      }

      if (pathname === "/api/admin/notices" && request.method === "POST") {
        const body = (await request.json().catch(() => null)) as {
          title?: string;
          markdown_body?: string;
          image_url?: string;
          actions?: NoticeAction[];
          target_type?: "all" | "not_clicked" | "clicked_action" | "test_device";
          target_notice_id?: string;
          target_action_id?: string;
          test_device_id?: string;
          os_type?: "all" | "arch" | "debian";
          version_rule?: "all" | "lte" | "neq" | "eq";
          target_version?: string;
          branch?: string;
          expires_hours?: number | null;
        } | null;

        if (!body?.title?.trim() || !body?.markdown_body?.trim()) {
          return json({ error: "Título y mensaje Markdown son obligatorios" }, 400);
        }

        const id = crypto.randomUUID();
        const now = Math.floor(Date.now() / 1000);
        const expiresAt =
          body.expires_hours && body.expires_hours > 0 ? now + Math.round(body.expires_hours * 3600) : null;
        const actions = Array.isArray(body.actions) ? body.actions : [];

        await env.DB.prepare(
          `INSERT INTO notices (id, title, markdown_body, image_url, actions_json, target_type, target_notice_id, target_action_id, test_device_id, os_type, version_rule, target_version, branch, active, created_at, expires_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)`
        )
          .bind(
            id,
            body.title.trim(),
            body.markdown_body.trim(),
            (body.image_url || "").trim(),
            JSON.stringify(actions),
            body.target_type || "all",
            (body.target_notice_id || "").trim(),
            (body.target_action_id || "").trim(),
            (body.test_device_id || "").trim(),
            (body.os_type || "all").trim(),
            (body.version_rule || "all").trim(),
            (body.target_version || "").trim(),
            (body.branch || "all").trim(),
            now,
            expiresAt
          )
          .run();

        return json({ ok: true, id }, 201);
      }

      const matchPatch = pathname.match(/^\/api\/admin\/notices\/([^/]+)$/);
      if (matchPatch && request.method === "PATCH") {
        const id = decodeURIComponent(matchPatch[1]);
        const body = (await request.json().catch(() => null)) as { active?: boolean; promote_to_all?: boolean } | null;
        if (body?.promote_to_all) {
          await env.DB.prepare(
            `UPDATE notices SET target_type = 'all', test_device_id = '', active = 1 WHERE id = ?`
          )
            .bind(id)
            .run();
        }
        if (typeof body?.active === "boolean") {
          await env.DB.prepare(`UPDATE notices SET active = ? WHERE id = ?`).bind(body.active ? 1 : 0, id).run();
        }
        return json({ ok: true });
      }

      if (matchPatch && request.method === "DELETE") {
        const id = decodeURIComponent(matchPatch[1]);
        await env.DB.prepare(`DELETE FROM notice_events WHERE notice_id = ?`).bind(id).run();
        await env.DB.prepare(`DELETE FROM notices WHERE id = ?`).bind(id).run();
        return json({ ok: true });
      }

      return json({ error: "Not found" }, 404);
    }

    // ── Protected Admin UI Pages ────────────────────────────────────────────
    if (pathname === "/login.html" || pathname === "/login") {
      if (await isAuthenticated(request, env)) {
        return Response.redirect(`${url.origin}/`, 302);
      }
      return env.ASSETS.fetch(new Request(new URL("/login.html", url.origin), request));
    }

    if (pathname === "/" || pathname === "/index.html") {
      if (!(await isAuthenticated(request, env))) {
        return Response.redirect(`${url.origin}/login`, 302);
      }
      return env.ASSETS.fetch(new Request(new URL("/index.html", url.origin), request));
    }

    return env.ASSETS.fetch(request);
  },
};
