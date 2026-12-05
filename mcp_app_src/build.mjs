import esbuild from "esbuild";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");
const webDir = path.join(rootDir, "app", "web");

const bundled = await esbuild.build({
  entryPoints: [path.join(__dirname, "main.js")],
  bundle: true,
  minify: true,
  format: "iife",
  target: ["es2020"],
  write: false,
});

const jsCode = bundled.outputFiles[0].text.replace(/<\/script>/gi, "<\\/script>");
const cssCode = fs.readFileSync(path.join(webDir, "style.css"), "utf-8");
const baseHtml = fs.readFileSync(path.join(webDir, "index.html"), "utf-8");

// 将样式与打包后的 MCP App SDK 脚本完整内联成单个自包含 HTML（使用函数替换避免 $&/$' 占位符破坏代码）
const hostThemePatch = `
/* MCP App 宿主主题自适应补丁（防止 100vh 高度溢出或异常滚动条） */
html, body {
  height: 100%;
  min-height: 100%;
  overflow-x: hidden;
  overflow-y: auto;
  font-family: var(--font-sans, "Segoe UI", "PingFang SC", "Microsoft YaHei", system-ui, sans-serif);
}
.auth-screen { min-height: 100%; padding: 20px; }
.app-shell { min-height: 100%; }
.bg-glow { opacity: 0.12; }
`;

// MCP App 默认 CSP 禁止 <form> 提交，构建时将 <form> 转为 <div>、submit 按钮转为 button
const cspSafeHtml = baseHtml
  .replace(/<form\b/gi, "<div")
  .replace(/<\/form>/gi, "</div>")
  .replace(/type="submit"/gi, 'type="button"')
  .replace(
    "<h1>LocalVault</h1>",
    '<h1>LocalVault <span class="tiny muted mono" style="font-weight:400">v1.0.5</span></h1>'
  );

const singleHtml = cspSafeHtml
  .replace(
    '<link rel="stylesheet" href="/static/style.css" />',
    () => `<style>\n${cssCode}\n${hostThemePatch}\n</style>`
  )
  .replace(
    '<script src="/static/app.js"></script>',
    () => `<script>\n${jsCode}\n</script>`
  );

// 写入前强制校验内联脚本语法完整，杜绝构建出坏页面
const scriptMatch = singleHtml.match(/<script>\n([\s\S]*?)\n<\/script>/);
if (!scriptMatch || scriptMatch[1].length < 10000) {
  throw new Error("内联脚本提取异常或长度过短，构建中止。");
}
new Function(scriptMatch[1]);

const outPath = path.join(webDir, "mcp_app.html");
fs.writeFileSync(outPath, singleHtml, "utf-8");
const kb = (Buffer.byteLength(singleHtml, "utf-8") / 1024).toFixed(1);
console.log(`MCP_APP_BUILT: ${outPath} (${kb} KB, JS_SYNTAX_OK)`);
