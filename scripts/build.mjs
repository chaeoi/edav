import { createHash, randomBytes } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";

const deployment = new URL(process.env.CF_PAGES_URL);
if (deployment.protocol !== "https:") throw new Error("CF_PAGES_URL must use HTTPS");

const code = randomBytes(32).toString("base64url");
const setup = {
  digest: createHash("sha256").update(code).digest("hex"),
  expiresAt: Date.now() + 24 * 60 * 60 * 1000,
};
// Only built deployments get the more specific /api/bootstrap route.
mkdirSync("functions/api", { recursive: true });
writeFileSync("functions/api/bootstrap.js", `import { handleRequest } from "../_lib/handler.js";
const setup = ${JSON.stringify(setup)};
export const onRequest = context => handleRequest(context, setup);
`);
console.log(`首次使用请访问 ${deployment.origin}/setup#${code} 完成初始化`);
console.log("部署成功后可打开，24 小时内有效。已有账号请忽略。请勿分享构建日志。");
