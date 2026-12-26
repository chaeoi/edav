const byId = id => document.getElementById(id);
const credentials = byId("credentials");
const retry = byId("retry");
const done = byId("done");
let code = "";
let password = "";

function status(title, message) {
  document.querySelector("h1").textContent = title;
  byId("message").textContent = message;
}

function clear() {
  code = password = "";
  byId("password").textContent = "";
  byId("feedback").textContent = "";
  credentials.hidden = retry.hidden = done.hidden = true;
}

function stop(message) {
  clear();
  status("初始化链接已失效", message);
}

function showPassword() {
  // Pages may supply a deployment-specific subdomain. Clients need the stable site URL.
  const site = new URL("/dav/", location.origin);
  if (/^[^.]+\.[^.]+\.pages\.dev$/.test(site.hostname)) {
    site.hostname = site.hostname.split(".").slice(1).join(".");
  }
  byId("address").textContent = site.href;
  byId("password").textContent = password;
  credentials.hidden = false;
}

async function initialize(checkExisting = false) {
  retry.hidden = true;
  status("正在初始化", "请保持此页面打开。");
  try {
    const res = await fetch("/api/bootstrap", {
      method: "POST",
      credentials: "omit",
      redirect: "error",
      signal: AbortSignal.timeout(15000),
      headers: { "Content-Type": "application/json", "X-Setup-Code": code },
      body: JSON.stringify({ password }),
    });
    if (res.status === 201 && (await res.json()).username === "admin") return success();
    if (checkExisting && [403, 409, 410].includes(res.status)) {
      // A previous POST may have committed even if its response never arrived.
      const auth = await fetch("/dav/", {
        method: "PROPFIND",
        headers: { Authorization: "Basic " + btoa("admin:" + password), Depth: "0" },
        credentials: "omit",
        redirect: "error",
        signal: AbortSignal.timeout(15000),
      });
      if (auth.status === 207) return success();
      if (auth.status !== 401 && auth.status !== 503) throw new Error();
    }
    if (res.status === 409) return stop("账号已创建。请使用首次初始化时保存的密码登录。");
    if (res.status === 410) return stop("链接已过期。如尚未创建账号，请重新部署并打开新链接。");
    if (res.status === 403) return stop("请从对应的生产部署构建日志中复制完整链接。");
    if (res.status === 503 && (await res.json()).code === "missing_build") {
      return stop("请将 Pages 构建命令设为 npm run build，重新部署后打开构建日志中的新链接。");
    }
    if (res.status === 500 && (await res.json()).code === "missing_db") {
      clear();
      return status("未绑定数据库", "请在生产环境添加 D1 绑定，变量名填 edav，再重新部署并使用新链接。");
    }
    throw new Error();
  } catch {
    if (!password) return;
    status("尚未确认初始化结果", "请先保存本次生成的密码，保持页面打开，检查网络和 D1 绑定后重新确认。");
    showPassword();
    retry.hidden = false;
  }
}

function success() {
  code = "";
  status("初始化完成", "请立即保存密码。刷新或离开页面后将无法再次查看，丢失密码将无法解密文件。");
  showPassword();
  done.hidden = false;
}

byId("copy").onclick = async () => {
  try {
    await navigator.clipboard.writeText(password);
    byId("feedback").textContent = "密码已复制";
  } catch {
    byId("feedback").textContent = "请选中密码手动复制";
  }
};
retry.onclick = () => initialize(true);
done.onclick = () => {
  clear();
  location.replace("/");
};
window.addEventListener("pagehide", () => stop("页面已关闭，无法再次查看密码。"));

function openLink() {
  const fragment = location.hash.slice(1);
  history.replaceState(null, "", "/setup");
  if (password) return;
  if (!/^[A-Za-z0-9_-]{43}$/.test(fragment)) {
    return stop("请从生产部署的构建日志打开完整链接。已创建的账号无法重复初始化。");
  }
  if (!window.isSecureContext || window.top !== window.self) {
    return stop("请在独立窗口通过 HTTPS 打开完整链接。");
  }
  code = fragment;
  const bytes = crypto.getRandomValues(new Uint8Array(24));
  password = btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_");
  initialize();
}

window.addEventListener("hashchange", openLink);
if (document.prerendering) document.addEventListener("prerenderingchange", openLink, { once: true });
else openLink();
