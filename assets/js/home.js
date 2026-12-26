const status = document.getElementById("setup");
status.textContent = "正在检查初始化状态…";

try {
  const res = await fetch("/api/setup", {
    method: "POST",
    credentials: "omit",
    redirect: "error",
    signal: AbortSignal.timeout(15000),
  });
  const data = await res.json();
  if (data.code === "missing_db") {
    status.textContent = "请在 Pages 生产环境绑定 D1，变量名填 edav。重新部署后刷新本页。";
  } else if (!res.ok || !data.ok) {
    throw new Error();
  } else if (data.initialized) {
    status.remove();
  } else {
    status.textContent = "请在 Cloudflare D1 中打开绑定的数据库，从 setup 表复制 link 列的完整链接，在浏览器中打开。链接有效期为 24 小时，请勿分享。";
  }
} catch {
  status.textContent = "无法确认初始化状态，请检查网络和 D1 绑定后刷新本页。";
}
