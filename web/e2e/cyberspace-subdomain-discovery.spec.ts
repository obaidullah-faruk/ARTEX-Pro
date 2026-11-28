import { expect, test } from "@playwright/test";

import { authCookieName } from "../src/lib/auth-cookie";
import { randomUUID } from "node:crypto";

test("new task requires red-team opt-in before selecting cyberspace providers", async ({ context, page, baseURL }) => {
  if (!baseURL) throw new Error("Playwright baseURL is required");

  const token = randomUUID();
  const cookieName = authCookieName(new URL(baseURL).port);
  const createRequest: { body?: Record<string, unknown> } = {};

  await context.addCookies([{ name: cookieName, value: token, url: baseURL }]);
  await context.addInitScript((value) => {
    localStorage.setItem("artex_token", value);
  }, token);

  await page.route("**/api/**", async (route) => {
    const request = route.request();
    const url = new URL(request.url());

    if (request.method() === "POST" && url.pathname === "/api/tasks") {
      createRequest.body = request.postDataJSON() as Record<string, unknown>;
      await route.fulfill({
        json: {
          id: "task-1",
          description: "测试对象 example.invalid",
          goal: "执行授权范围内的安全测试",
          status: "created",
          created_at: "2026-11-29T00:00:00Z",
        },
      });
      return;
    }

    if (request.method() === "GET" && url.pathname === "/api/cyberspace-search/providers") {
      await route.fulfill({
        json: {
          providers: [
            {
              id: "fofa",
              name: "FOFA",
              enabled: true,
              configured: true,
              asset_lookup_supported: false,
              subdomain_discovery_supported: true,
              discovery_capabilities: ["子域名", "ICP备案主体", "证书持有者组织", "被动服务标题/协议/端口/服务端"],
            },
            {
              id: "hunter_how",
              name: "hunter.how",
              enabled: true,
              configured: true,
              asset_lookup_supported: false,
              subdomain_discovery_supported: false,
              discovery_capabilities: [],
            },
          ],
        },
      });
      return;
    }

    if (request.method() === "GET" && url.pathname === "/api/tasks") {
      await route.fulfill({ json: { tasks: [], active: "" } });
      return;
    }
    if (request.method() === "GET" && url.pathname === "/api/task-categories") {
      await route.fulfill({ json: { categories: [] } });
      return;
    }
    if (request.method() === "GET" && url.pathname === "/api/llm/profiles") {
      await route.fulfill({ json: { profiles: [] } });
      return;
    }
    if (request.method() === "GET" && url.pathname === "/api/companies") {
      await route.fulfill({ json: [] });
      return;
    }

    await route.fulfill({ json: {} });
  });

  await page.goto("/function/tasks");
  await page.getByRole("button", { name: "新建任务" }).click();

  const dialog = page.getByRole("dialog");
  await expect(dialog.getByText("红队专项", { exact: true })).toBeVisible();
  await expect(
    dialog.getByText(
      "勾选后会按所选来源进行被动发现，可能消耗供应商查询额度与 LLM Token。结果先进入候选清单，由 Work Skill 评估；仅明确选择且通过归属及拦截规则复核的候选会进入测试。",
      { exact: true },
    ),
  ).toBeVisible();
  await expect(dialog.getByText(/FOFA 还提供 ICP、\s*证书组织及被动服务信息/)).toBeVisible();
  await expect(dialog.getByText(/自动发现：子域名 \/ ICP备案主体 \/ 证书持有者组织 \/ 被动服务标题/)).toBeVisible();

  const fofa = dialog.getByRole("checkbox", { name: /FOFA/ });
  const hunterHow = dialog.getByRole("checkbox", { name: /hunter\.how/ });
  const redTeam = dialog.getByRole("checkbox", { name: "网络空间搜索引擎（实验功能）" });
  await expect(redTeam).not.toBeChecked();
  await expect(fofa).not.toBeChecked();
  await expect(fofa).toBeDisabled();
  await expect(hunterHow).toBeDisabled();

  await dialog.getByLabel("描述").fill("测试对象 example.invalid");
  await dialog.getByLabel("目标").fill("执行授权范围内的安全测试");
  await redTeam.check();
  await expect(fofa).toBeEnabled();
  await fofa.check();
  await redTeam.uncheck();
  await expect(fofa).not.toBeChecked();
  await expect(fofa).toBeDisabled();
  await redTeam.check();
  await fofa.check();
  await dialog.getByRole("button", { name: "创建", exact: true }).click();

  await expect(dialog).toBeHidden();
  expect(createRequest.body?.cyberspace_provider_ids).toEqual(["fofa"]);
});
