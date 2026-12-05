import {
  App,
  applyDocumentTheme,
  applyHostStyleVariables,
} from "@modelcontextprotocol/ext-apps";

(() => {
  "use strict";

  const app = new App({ name: "本地保险箱", version: "1.0.5" }, {}, { autoResize: false });

  const state = {
    connected: false,
    initialized: false,
    unlocked: false,
    lockEpoch: 0,
    vaultDir: "",
    vaultPath: "",
    autoLockSeconds: 900,
    remainingLockSeconds: 0,
    clipboardClearSeconds: 15,
    statusRefreshing: false,
    authSubmitting: false,
    currentView: "all",
    searchQuery: "",
    entries: [],
    grants: [],
    adapters: null,
    activeAdapterTab: "prompt",
    editingEntry: null,
    pendingFiles: [],
    editorTarget: null,
  };

  const KIND_LABELS = {
    password: "密码库",
    api_key: "API Key",
    network_config: "网络配置原件",
  };

  const VIEW_TITLES = {
    all: ["全部资产", "统一加密收纳，单键掌控 Agent 调用权限"],
    password: ["密码库", "个人核心账号与密码，默认严禁 Agent 访问"],
    api_key: ["API Key 库", "勾选『允许 Agent 调用』即可无明文注入环境变量"],
    network_config: ["网络配置原件", "直接拖拽文件入库，支持文本在线微调与用完即焚注入"],
    agent: ["Agent 授权中心", "独立 Windows DPAPI 授权层与跨客户端一键接入"],
  };

  const $ = (id) => document.getElementById(id);

  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function toast(message, type = "ok", durationMs = 3400) {
    const el = document.createElement("div");
    el.className = `toast ${type}`;
    el.textContent = message;
    $("toast-container").appendChild(el);
    setTimeout(() => el.remove(), durationMs);
  }

  function formatCountdown(sec) {
    const m = Math.floor(sec / 60);
    const s = sec % 60;
    return `${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
  }

  function formatBytes(n) {
    if (!n) return "0 B";
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  }

  function arrayBufferToBase64(buffer) {
    const bytes = new Uint8Array(buffer);
    let binary = "";
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
      binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
    }
    return btoa(binary);
  }

  function triggerBase64Download(filename, b64) {
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    const blob = new Blob([bytes], { type: "application/octet-stream" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function reportRuntimeError(prefix, err) {
    const msg = `${prefix}: ${err?.message || err || "未知异常"}`;
    toast(msg, "err");
    if (!state.unlocked) {
      const el = $("auth-error");
      if (el) {
        el.textContent = msg;
        el.classList.remove("hidden");
      }
    }
  }

  async function writeClipboardCompat(text) {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      try {
        await navigator.clipboard.writeText(text);
        return true;
      } catch (_) {}
    }
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.top = "-9999px";
    ta.style.left = "-9999px";
    document.body.appendChild(ta);
    ta.focus();
    ta.select();
    let ok = false;
    try {
      ok = document.execCommand("copy");
    } catch (_) {
      ok = false;
    }
    ta.remove();
    return ok;
  }

  async function callTool(name, args = {}) {
    if (!state.connected) {
      throw new Error("正在连接本地保险箱服务，请稍候 1 秒后重试。");
    }
    const res = await app.callServerTool({ name, arguments: args });
    let data = res?.structuredContent;
    if (!data && Array.isArray(res?.content) && res.content[0]?.text) {
      try {
        data = JSON.parse(res.content[0].text);
      } catch (_) {
        data = { ok: !res.isError, raw: res.content[0].text };
      }
    }
    if (res?.isError || data?.ok === false) {
      const msg = data?.error || "操作失败";
      if (String(msg).includes("已锁定")) {
        showLockScreen("超过无操作时限已自动锁定（后台已授权 Agent 不受影响）");
      }
      throw new Error(msg);
    }
    if (state.unlocked && name !== "app_vault_lock" && name !== "app_vault_status") {
      state.remainingLockSeconds = state.autoLockSeconds;
      const cd = $("lock-countdown");
      if (cd) cd.textContent = formatCountdown(state.remainingLockSeconds);
    }
    return data || {};
  }

  async function copySensitive(text, label) {
    const copied = await writeClipboardCompat(text);
    if (copied) {
      toast(`已复制 ${label}（${state.clipboardClearSeconds} 秒后尝试清空剪贴板）`);
      const snap = text;
      setTimeout(async () => {
        try {
          if (navigator.clipboard?.readText && navigator.clipboard?.writeText) {
            const cur = await navigator.clipboard.readText();
            if (cur === snap) await navigator.clipboard.writeText("");
          }
        } catch (_) {}
      }, state.clipboardClearSeconds * 1000);
    } else {
      toast("复制受沙箱限制，可点『详情』选中手动复制", "err");
    }
  }

  async function copyPlain(text, label) {
    const copied = await writeClipboardCompat(text);
    if (copied) {
      toast(`已复制 ${label}`);
    } else {
      toast("复制失败，请手动选中复制", "err");
    }
  }

  function clearSensitiveUIOnLock() {
    state.lockEpoch += 1;
    state.entries = [];
    state.grants = [];
    state.editingEntry = null;
    state.pendingFiles = [];
    state.editorTarget = null;

    ["entry-modal", "editor-modal", "history-modal", "dir-modal"].forEach((id) => {
      const el = $(id);
      if (el) el.classList.add("hidden");
    });

    resetEntryFormFields();
    if ($("f-secret")) $("f-secret").type = "password";
    if ($("f-pending-files")) $("f-pending-files").innerHTML = "";
    if ($("f-attachments-list")) $("f-attachments-list").innerHTML = "";
    if ($("editor-textarea")) $("editor-textarea").value = "";
    if ($("editor-filename")) $("editor-filename").textContent = "";
    if ($("editor-meta")) $("editor-meta").textContent = "";
    if ($("history-list")) $("history-list").innerHTML = "";
    if ($("entries-grid")) $("entries-grid").innerHTML = "";
    if ($("agent-grants-list")) $("agent-grants-list").innerHTML = "";
  }

  function showLockScreen(bannerMsg = "") {
    state.unlocked = false;
    clearSensitiveUIOnLock();
    $("app-shell").classList.add("hidden");
    $("auth-screen").classList.remove("hidden");
    $("master-password").value = "";
    $("master-password-confirm").value = "";
    if (bannerMsg) {
      $("auth-error").textContent = bannerMsg;
      $("auth-error").classList.remove("hidden");
    } else {
      $("auth-error").classList.add("hidden");
    }
    $("master-password").focus();
  }

  function renderAuthMode() {
    if (!state.initialized) {
      $("auth-mode-badge").textContent = "首次启动 · 初始化标准 .kdbx 加密主库";
      $("confirm-password-field").classList.remove("hidden");
      $("pwd-strength-wrap").classList.remove("hidden");
      $("auth-submit-btn").textContent = "创建加密保险箱";
    } else {
      $("auth-mode-badge").textContent = "已锁定 · 请输入主密码解锁";
      $("confirm-password-field").classList.add("hidden");
      $("pwd-strength-wrap").classList.add("hidden");
      $("auth-submit-btn").textContent = "解锁保险箱";
    }
  }

  async function applyStatus(st) {
    const wasUnlocked = state.unlocked;
    state.initialized = Boolean(st.initialized);
    state.unlocked = Boolean(st.unlocked);
    state.vaultDir = st.vault_dir || "";
    state.vaultPath = st.vault_path || "";
    if (st.auto_lock_minutes) {
      state.autoLockSeconds = Math.max(60, Number(st.auto_lock_minutes) * 60);
    }
    state.remainingLockSeconds = st.remaining_lock_seconds || 0;
    state.clipboardClearSeconds = st.clipboard_clear_seconds || 15;
    $("auth-vault-path").textContent = st.vault_dir || st.vault_path || "";
    $("auth-vault-path").title = st.vault_path || "";
    $("sidebar-vault-path").textContent = st.vault_dir || st.vault_path || "";
    $("sidebar-vault-path").title = st.vault_path || "";
    $("cnt-agent").textContent = String(st.agent_grant_count || 0);
    $("lock-countdown").textContent = formatCountdown(state.remainingLockSeconds);
    renderAuthMode();

    if (state.unlocked) {
      $("auth-screen").classList.add("hidden");
      $("app-shell").classList.remove("hidden");
      await loadAllData();
    } else if (wasUnlocked || !$("master-password").value) {
      showLockScreen();
    } else {
      $("app-shell").classList.add("hidden");
      $("auth-screen").classList.remove("hidden");
    }
  }

  async function refreshStatus() {
    if (state.statusRefreshing) return;
    state.statusRefreshing = true;
    try {
      const st = await callTool("app_vault_status");
      await applyStatus(st);
    } catch (err) {
      reportRuntimeError("同步保险箱状态失败", err);
    } finally {
      state.statusRefreshing = false;
    }
  }

  async function loadAllData() {
    const res = await callTool("app_vault_list_entries");
    state.entries = res.entries || [];
    state.grants = res.grants || [];
    updateCounts();
    renderCurrentView();
  }

  function updateCounts() {
    const byKind = { password: 0, api_key: 0, network_config: 0 };
    for (const e of state.entries) {
      if (byKind[e.kind] !== undefined) byKind[e.kind] += 1;
    }
    $("cnt-all").textContent = String(state.entries.length);
    $("cnt-password").textContent = String(byKind.password);
    $("cnt-api_key").textContent = String(byKind.api_key);
    $("cnt-network_config").textContent = String(byKind.network_config);
    $("cnt-agent").textContent = String(state.grants.length);
  }

  function renderCurrentView() {
    const [title, sub] = VIEW_TITLES[state.currentView] || VIEW_TITLES.all;
    $("view-title").textContent = title;
    $("view-subtitle").textContent = sub;

    document.querySelectorAll(".nav-item").forEach((b) => {
      b.classList.toggle("active", b.dataset.view === state.currentView);
    });

    const isAgentView = state.currentView === "agent";
    $("agent-view").classList.toggle("hidden", !isAgentView);
    $("entries-grid").classList.toggle("hidden", isAgentView);
    $("empty-state").classList.add("hidden");
    $("quick-dropzone").classList.toggle("hidden", state.currentView !== "network_config");

    if (isAgentView) {
      renderAgentView();
      return;
    }

    const q = state.searchQuery.trim().toLowerCase();
    const filtered = state.entries.filter((e) => {
      if (state.currentView !== "all" && e.kind !== state.currentView) return false;
      if (!q) return true;
      const hay = [
        e.title, e.username, e.url, e.base_url, e.env_name, e.grant_id, e.notes_public,
        ...(e.attachments || []).map((a) => a.filename),
      ].join(" ").toLowerCase();
      return hay.includes(q);
    });

    if (filtered.length === 0) {
      $("entries-grid").innerHTML = "";
      $("empty-state").classList.remove("hidden");
      return;
    }

    $("entries-grid").innerHTML = filtered.map((e) => {
      const chips = [];
      if (e.username) chips.push(`<span class="chip">${escapeHtml(e.username)}</span>`);
      if (e.env_name) chips.push(`<span class="chip mono">${escapeHtml(e.env_name)}</span>`);
      if (e.base_url) chips.push(`<span class="chip mono">${escapeHtml(e.base_url)}</span>`);
      for (const a of (e.attachments || [])) {
        chips.push(`<span class="chip file-chip mono">📎 ${escapeHtml(a.filename)} (${formatBytes(a.size_bytes)})</span>`);
      }

      const firstTextAtt = (e.attachments || []).find((a) => a.is_text);
      const firstAtt = (e.attachments || [])[0];

      return `
        <article class="entry-card glass" data-uuid="${escapeHtml(e.uuid)}">
          <div class="card-head">
            <div class="card-title">${escapeHtml(e.title)}</div>
            <span class="badge badge-${escapeHtml(e.kind)}">${escapeHtml(KIND_LABELS[e.kind] || e.kind)}</span>
          </div>
          ${chips.length ? `<div class="chip-row">${chips.join("")}</div>` : ""}
          ${e.notes_public ? `<p class="muted small">${escapeHtml(e.notes_public)}</p>` : ""}
          <div class="card-foot">
            <div class="row-gap">
              ${e.has_secret ? `<button class="btn btn-ghost btn-xs act-copy" data-uuid="${escapeHtml(e.uuid)}">复制密钥</button>` : ""}
              ${firstTextAtt ? `<button class="btn btn-ghost btn-xs act-preview" data-uuid="${escapeHtml(e.uuid)}" data-file="${escapeHtml(firstTextAtt.filename)}">预览/微调</button>` : ""}
              ${firstAtt ? `<button class="btn btn-ghost btn-xs act-download" data-uuid="${escapeHtml(e.uuid)}" data-file="${escapeHtml(firstAtt.filename)}">导出</button>` : ""}
              <button class="btn btn-ghost btn-xs act-edit" data-uuid="${escapeHtml(e.uuid)}">详情</button>
            </div>
            <label class="agent-toggle-inline" title="开启后仅同步此条目至 Windows DPAPI 授权层供 Agent 安全注入">
              <span>Agent</span>
              <span class="switch">
                <input type="checkbox" class="act-grant" data-uuid="${escapeHtml(e.uuid)}" ${e.agent_allowed ? "checked" : ""} />
                <span class="slider"></span>
              </span>
            </label>
          </div>
        </article>
      `;
    }).join("");
  }

  async function renderAgentView() {
    const listEl = $("agent-grants-list");
    if (!state.grants.length) {
      listEl.innerHTML = `<p class="muted small">暂未授权任何条目给 Agent。请在 API Key 库或网络配置原件卡片右下角打开『Agent』开关。</p>`;
    } else {
      listEl.innerHTML = state.grants.map((g) => {
        const cliExample = g.payload_type === "file"
          ? `secret-run run --file ${g.grant_id} -- python your_script.py`
          : `secret-run run --secret ${g.grant_id} -- python your_script.py`;
        return `
          <div class="grant-row">
            <div>
              <div class="row-gap">
                <strong class="mono">${escapeHtml(g.grant_id)}</strong>
                <span class="badge badge-${escapeHtml(g.kind)}">${escapeHtml(KIND_LABELS[g.kind] || g.kind)}</span>
                <span class="chip mono">${escapeHtml(g.payload_type === "file" ? `📎 ${g.filename}` : g.env_name)}</span>
              </div>
              <p class="muted tiny" style="margin-top:4px">${escapeHtml(g.title)}${g.notes_public ? ` · ${escapeHtml(g.notes_public)}` : ""}</p>
            </div>
            <button class="btn btn-ghost btn-xs act-copy-cli" data-cmd="${escapeHtml(cliExample)}">复制注入命令</button>
          </div>
        `;
      }).join("");
    }

    if (!state.adapters) {
      try {
        state.adapters = await callTool("app_vault_get_adapters");
      } catch (err) {
        toast(`加载适配器失败: ${err.message}`, "err");
        return;
      }
    }
    renderAdapterTab();
  }

  function renderAdapterTab() {
    if (!state.adapters) return;
    const map = {
      prompt: state.adapters.agent_onboarding_prompt,
      json: state.adapters.mcp_config_json,
      toml: state.adapters.codex_mcp_config_toml,
      rule: state.adapters.ide_rule_markdown,
    };
    $("adapter-code").textContent = map[state.activeAdapterTab] || "";
  }

  function updateModalFieldVisibility(kind) {
    const isConfig = kind === "network_config";
    const isApi = kind === "api_key";
    $("wrap-username").classList.toggle("hidden", isConfig || isApi);
    $("wrap-secret").classList.toggle("hidden", isConfig);
    $("label-secret").textContent = isApi ? "API Key / Token 密钥" : "登录密码";
    $("f-url").placeholder = isApi ? "Base URL（如 https://api.openai.com/v1）" : "https://...";
  }

  function resetEntryFormFields() {
    $("f-uuid").value = "";
    $("f-title").value = "";
    $("f-username").value = "";
    $("f-url").value = "";
    $("f-secret").value = "";
    $("f-grant-id").value = "";
    $("f-env-name").value = "";
    $("f-notes-public").value = "";
    $("f-notes").value = "";
    $("f-agent-allowed").checked = false;
    $("f-file-input").value = "";
  }

  function openEntryModal(entry = null) {
    state.editingEntry = entry;
    state.pendingFiles = [];
    $("f-pending-files").innerHTML = "";
    resetEntryFormFields();
    $("f-secret").type = "password";

    if (entry) {
      $("modal-title").textContent = "编辑资产";
      $("f-uuid").value = entry.uuid;
      $("f-kind").value = entry.kind;
      $("f-kind").disabled = true;
      $("f-title").value = entry.title || "";
      $("f-username").value = entry.username || "";
      $("f-url").value = entry.kind === "api_key" ? (entry.base_url || entry.url || "") : (entry.url || "");
      $("f-secret").value = entry.secret || "";
      $("f-grant-id").value = entry.grant_id || "";
      $("f-env-name").value = entry.env_name || "";
      $("f-notes-public").value = entry.notes_public || "";
      $("f-notes").value = entry.notes || "";
      $("f-agent-allowed").checked = Boolean(entry.agent_allowed);
      $("btn-delete-entry").classList.remove("hidden");
      $("btn-view-history").classList.toggle("hidden", !(entry.history_count > 0));
      renderModalAttachments(entry);
    } else {
      const defaultKind = ["password", "api_key", "network_config"].includes(state.currentView)
        ? state.currentView : "api_key";
      $("modal-title").textContent = "新增资产";
      $("f-uuid").value = "";
      $("f-kind").disabled = false;
      $("f-kind").value = defaultKind;
      $("f-attachments-list").innerHTML = "";
      $("btn-delete-entry").classList.add("hidden");
      $("btn-view-history").classList.add("hidden");
    }

    updateModalFieldVisibility($("f-kind").value);
    $("entry-modal").classList.remove("hidden");
    $("f-title").focus();
  }

  function renderModalAttachments(entry) {
    const list = $("f-attachments-list");
    const atts = entry.attachments || [];
    if (!atts.length) {
      list.innerHTML = `<p class="muted tiny">暂无加密附件，可点击右上角『+ 上传文件』添加任意原件。</p>`;
      return;
    }
    list.innerHTML = atts.map((a) => `
      <div class="att-item">
        <div class="mono small">${escapeHtml(a.filename)} <span class="muted tiny">(${formatBytes(a.size_bytes)})</span></div>
        <div class="row-gap">
          ${a.is_text ? `<button type="button" class="btn btn-ghost btn-xs modal-att-edit" data-file="${escapeHtml(a.filename)}">在线微调</button>` : ""}
          <button type="button" class="btn btn-ghost btn-xs modal-att-dl" data-file="${escapeHtml(a.filename)}">导出</button>
          <button type="button" class="btn btn-danger-ghost btn-xs modal-att-del" data-file="${escapeHtml(a.filename)}">删除</button>
        </div>
      </div>
    `).join("");
  }

  async function uploadFileObject(uuid, file) {
    const buf = await file.arrayBuffer();
    const b64 = arrayBufferToBase64(buf);
    await callTool("app_vault_upload_attachment", {
      uuid,
      filename: file.name,
      content_b64: b64,
    });
  }

  async function openTextEditor(uuid, filename) {
    const epoch = state.lockEpoch;
    try {
      const data = await callTool("app_vault_read_attachment_text", { uuid, filename });
      if (!state.unlocked || epoch !== state.lockEpoch) return;
      state.editorTarget = { uuid, filename };
      $("editor-filename").textContent = data.filename;
      $("editor-textarea").value = data.content;
      $("editor-meta").textContent = `${formatBytes(data.size_bytes)} · UTF-8`;
      $("editor-modal").classList.remove("hidden");
    } catch (err) {
      toast(`读取配置文件失败: ${err.message}`, "err");
    }
  }

  async function downloadAttachment(uuid, filename) {
    try {
      toast("请在弹出的系统窗口选择保存位置…", "ok", 2200);
      const data = await callTool("app_vault_download_attachment", {
        uuid,
        filename,
        save_native: true,
      });
      if (data.cancelled) {
        toast("已取消导出");
        return;
      }
      if (data.saved_path) {
        toast(`已保存至：${data.saved_path}`, "ok", 6500);
        return;
      }
      if (data.content_b64) {
        triggerBase64Download(data.filename, data.content_b64);
        toast(`已导出 ${data.filename}`);
      }
    } catch (err) {
      toast(`导出失败: ${err.message}`, "err");
    }
  }

  async function quickIngestFiles(fileList) {
    const files = Array.from(fileList || []);
    if (!files.length) return;
    let okCount = 0;
    for (const file of files) {
      try {
        const stem = file.name.replace(/\.[^.]+$/, "") || file.name;
        const created = await callTool("app_vault_create_entry", {
          kind: "network_config",
          title: stem,
          notes_public: `网络配置文件原件 (${file.name})`,
          agent_allowed: false,
        });
        await uploadFileObject(created.uuid, file);
        okCount += 1;
      } catch (err) {
        toast(`导入 ${file.name} 失败: ${err.message}`, "err");
      }
    }
    if (okCount > 0) {
      toast(`已加密收纳 ${okCount} 个网络配置文件原件`);
      await loadAllData();
    }
  }

  function renderDirInspect(info) {
    const box = $("dir-inspect-box");
    const copyWrap = $("dir-copy-wrap");
    box.classList.remove("hidden", "found");
    if (info.has_existing_vault) {
      box.classList.add("found");
      box.textContent = `检测到已有加密主库：${info.vault_path}。切换后输入原主密码即可直接接管，并自动为本机重建已授权的 Agent 条目。`;
      copyWrap.classList.add("hidden");
      $("dir-copy-current").checked = false;
    } else {
      box.textContent = `该目录暂无 vault.kdbx（${info.dir_exists ? "已存在目录" : "将自动新建目录"}）。切换后可在该目录新建加密库${state.initialized ? "，或勾选下方将当前库安全复制过去" : ""}。`;
      copyWrap.classList.toggle("hidden", !state.initialized || info.is_current);
    }
  }

  function openDirModal() {
    $("dir-path-input").value = state.vaultDir || "";
    $("dir-inspect-box").classList.add("hidden");
    $("dir-copy-wrap").classList.add("hidden");
    $("dir-copy-current").checked = false;
    $("dir-modal").classList.remove("hidden");
    $("dir-path-input").focus();
  }

  function bindEvents() {
    // 将“退出本地服务”按钮在侧边栏模式中改为“外部桌面窗口打开”
    const shutdownBtn = $("btn-shutdown");
    if (shutdownBtn) {
      shutdownBtn.textContent = "在桌面独立窗口打开";
      shutdownBtn.className = "btn btn-ghost btn-sm";
      shutdownBtn.addEventListener("click", async () => {
        try {
          await callTool("app_vault_open_desktop");
          toast("已拉起外部独立桌面窗口");
        } catch (err) {
          toast(`打开外部窗口失败: ${err.message}`, "err");
        }
      });
    }

    $("toggle-master-vis").addEventListener("click", () => {
      const inp = $("master-password");
      inp.type = inp.type === "password" ? "text" : "password";
    });

    $("master-password").addEventListener("input", (e) => {
      if (state.initialized) return;
      const v = e.target.value;
      let score = 0;
      if (v.length >= 10) score += 25;
      if (v.length >= 14) score += 25;
      if (/[A-Z]/.test(v) && /[a-z]/.test(v)) score += 20;
      if (/\d/.test(v)) score += 15;
      if (/[^A-Za-z0-9]/.test(v)) score += 15;
      const fill = $("pwd-strength-fill");
      fill.style.width = `${Math.min(100, score)}%`;
      fill.style.background = score >= 75 ? "#10b981" : score >= 45 ? "#f59e0b" : "#f43f5e";
      $("pwd-strength-label").textContent = score >= 75 ? "强度：高（推荐）" : score >= 45 ? "强度：中，建议更长" : "强度：弱，请至少 10 位以上";
    });

    async function handleAuthSubmit() {
      if (state.authSubmitting) return;
      $("auth-error").classList.add("hidden");
      const pwd = $("master-password").value;
      if (!pwd) {
        $("auth-error").textContent = "请输入主密码。";
        $("auth-error").classList.remove("hidden");
        return;
      }
      if (!state.initialized) {
        const confirmPwd = $("master-password-confirm").value;
        if (pwd !== confirmPwd) {
          $("auth-error").textContent = "两次输入的主密码不一致，请核对。";
          $("auth-error").classList.remove("hidden");
          return;
        }
      }
      const btn = $("auth-submit-btn");
      state.authSubmitting = true;
      btn.disabled = true;
      btn.textContent = state.initialized ? "正在解锁…" : "正在创建主库…";
      try {
        const tool = state.initialized ? "app_vault_unlock" : "app_vault_init";
        const res = await callTool(tool, { master_password: pwd });
        if (state.initialized && res.resynced_grants > 0) {
          toast(`保险箱已解锁，并已为本机自动重建 ${res.resynced_grants} 条 Agent 安全授权`);
        } else {
          toast(state.initialized ? "保险箱已解锁" : "加密主库初始化成功");
        }
        await applyStatus(res);
      } catch (err) {
        $("auth-error").textContent = err.message;
        $("auth-error").classList.remove("hidden");
      } finally {
        state.authSubmitting = false;
        btn.disabled = false;
        renderAuthMode();
      }
    }

    $("auth-submit-btn").addEventListener("click", handleAuthSubmit);
    ["master-password", "master-password-confirm"].forEach((id) => {
      $(id).addEventListener("keydown", (e) => {
        if (e.key === "Enter") {
          e.preventDefault();
          handleAuthSubmit();
        }
      });
    });

    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.currentView = btn.dataset.view;
        renderCurrentView();
      });
    });

    $("search-input").addEventListener("input", (e) => {
      state.searchQuery = e.target.value;
      renderCurrentView();
    });

    $("btn-new-entry").addEventListener("click", () => openEntryModal(null));
    $("f-kind").addEventListener("change", (e) => updateModalFieldVisibility(e.target.value));
    $("btn-toggle-f-secret").addEventListener("click", () => {
      const inp = $("f-secret");
      inp.type = inp.type === "password" ? "text" : "password";
    });

    $("btn-gen-pwd").addEventListener("click", () => {
      const chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_";
      const arr = new Uint32Array(22);
      crypto.getRandomValues(arr);
      let out = "";
      for (const v of arr) out += chars[v % chars.length];
      $("f-secret").value = out;
      $("f-secret").type = "text";
    });

    $("f-file-input").addEventListener("change", async (e) => {
      const files = Array.from(e.target.files || []);
      if (!files.length) return;
      if (state.editingEntry) {
        for (const f of files) {
          try {
            await uploadFileObject(state.editingEntry.uuid, f);
            toast(`已加密上传 ${f.name}`);
          } catch (err) {
            toast(`上传失败: ${err.message}`, "err");
          }
        }
        state.editingEntry = await callTool("app_vault_get_entry", { uuid: state.editingEntry.uuid });
        renderModalAttachments(state.editingEntry);
        await loadAllData();
      } else {
        state.pendingFiles.push(...files);
        $("f-pending-files").innerHTML = state.pendingFiles
          .map((f) => `<span class="chip file-chip mono">📎 待上传: ${escapeHtml(f.name)}</span>`).join("");
      }
      e.target.value = "";
    });

    async function handleEntrySubmit() {
      const uuid = $("f-uuid").value;
      const kind = $("f-kind").value;
      const title = $("f-title").value.trim();
      if (!title) {
        toast("请填写名称 / 标题", "err");
        $("f-title").focus();
        return;
      }
      const urlVal = $("f-url").value.trim();
      const payload = {
        kind,
        title,
        username: $("f-username").value.trim(),
        secret: $("f-secret").value,
        url: urlVal,
        base_url: kind === "api_key" ? urlVal : "",
        grant_id: $("f-grant-id").value.trim(),
        env_name: $("f-env-name").value.trim(),
        notes_public: $("f-notes-public").value.trim(),
        notes: $("f-notes").value,
        agent_allowed: $("f-agent-allowed").checked,
      };

      try {
        if (uuid) {
          delete payload.kind;
          await callTool("app_vault_update_entry", { uuid, ...payload });
        } else {
          const saved = await callTool("app_vault_create_entry", payload);
          for (const f of state.pendingFiles) {
            await uploadFileObject(saved.uuid, f);
          }
        }
        $("entry-modal").classList.add("hidden");
        toast(uuid ? "已保存修改并同步授权状态" : "已安全存入加密主库");
        await loadAllData();
      } catch (err) {
        toast(err.message, "err");
      }
    }

    const saveEntryBtn = $("btn-save-entry") || document.querySelector("#entry-form button[data-submit-entry]") || document.querySelector("#entry-form .btn-primary");
    if (saveEntryBtn) saveEntryBtn.addEventListener("click", handleEntrySubmit);

    let deleteConfirmTimer = null;
    $("btn-delete-entry").addEventListener("click", async () => {
      if (!state.editingEntry) return;
      const btn = $("btn-delete-entry");
      if (btn.dataset.armed !== "1") {
        btn.dataset.armed = "1";
        btn.textContent = "再次点击确认删除";
        clearTimeout(deleteConfirmTimer);
        deleteConfirmTimer = setTimeout(() => {
          btn.dataset.armed = "";
          btn.textContent = "删除条目";
        }, 4000);
        return;
      }
      btn.dataset.armed = "";
      btn.textContent = "删除条目";
      try {
        await callTool("app_vault_delete_entry", { uuid: state.editingEntry.uuid });
        $("entry-modal").classList.add("hidden");
        toast("已删除条目并清除关联授权");
        await loadAllData();
      } catch (err) {
        toast(err.message, "err");
      }
    });

    $("btn-view-history").addEventListener("click", async () => {
      if (!state.editingEntry) return;
      try {
        const data = await callTool("app_vault_get_history", { uuid: state.editingEntry.uuid });
        const items = data.history || [];
        $("history-list").innerHTML = items.length
          ? items.map((h) => `
            <div class="history-item">
              <div class="row-between">
                <strong>${escapeHtml(h.title)}</strong>
                <span class="mono tiny muted">${escapeHtml(h.mtime)}</span>
              </div>
              <div class="tiny muted" style="margin-top:4px">附件: ${h.attachments.length ? escapeHtml(h.attachments.join(", ")) : "无"}</div>
            </div>
          `).join("")
          : `<p class="muted small">暂无历史版本。</p>`;
        $("history-modal").classList.remove("hidden");
      } catch (err) {
        toast(err.message, "err");
      }
    });

    $("f-attachments-list").addEventListener("click", async (e) => {
      if (!state.editingEntry) return;
      const file = e.target.dataset.file;
      if (!file) return;
      if (e.target.classList.contains("modal-att-edit")) {
        await openTextEditor(state.editingEntry.uuid, file);
      } else if (e.target.classList.contains("modal-att-dl")) {
        await downloadAttachment(state.editingEntry.uuid, file);
      } else if (e.target.classList.contains("modal-att-del")) {
        const btn = e.target;
        if (btn.dataset.armed !== "1") {
          btn.dataset.armed = "1";
          btn.textContent = "确认删除?";
          setTimeout(() => { btn.dataset.armed = ""; btn.textContent = "删除"; }, 4000);
          return;
        }
        await callTool("app_vault_delete_attachment", { uuid: state.editingEntry.uuid, filename: file });
        state.editingEntry = await callTool("app_vault_get_entry", { uuid: state.editingEntry.uuid });
        renderModalAttachments(state.editingEntry);
        await loadAllData();
        toast(`已移除附件 ${file}`);
      }
    });

    $("entries-grid").addEventListener("click", async (e) => {
      const btn = e.target.closest("button");
      if (!btn) return;
      const uuid = btn.dataset.uuid;
      if (!uuid) return;
      const epoch = state.lockEpoch;
      try {
        if (btn.classList.contains("act-copy")) {
          const detail = await callTool("app_vault_get_entry", { uuid });
          if (!state.unlocked || epoch !== state.lockEpoch) return;
          await copySensitive(detail.secret || "", detail.title);
        } else if (btn.classList.contains("act-edit")) {
          const detail = await callTool("app_vault_get_entry", { uuid });
          if (!state.unlocked || epoch !== state.lockEpoch) return;
          openEntryModal(detail);
        } else if (btn.classList.contains("act-preview")) {
          await openTextEditor(uuid, btn.dataset.file);
        } else if (btn.classList.contains("act-download")) {
          await downloadAttachment(uuid, btn.dataset.file);
        }
      } catch (err) {
        toast(err.message, "err");
      }
    });

    $("entries-grid").addEventListener("change", async (e) => {
      if (!e.target.classList.contains("act-grant")) return;
      const uuid = e.target.dataset.uuid;
      const allowed = e.target.checked;
      try {
        await callTool("app_vault_toggle_grant", { uuid, allowed });
        toast(allowed ? "已开启 Agent 安全调用（同步至 DPAPI 授权层）" : "已关闭 Agent 调用并物理销毁授权载荷");
        await loadAllData();
      } catch (err) {
        e.target.checked = !allowed;
        toast(err.message, "err");
      }
    });

    $("agent-grants-list").addEventListener("click", (e) => {
      const btn = e.target.closest(".act-copy-cli");
      if (btn) copyPlain(btn.dataset.cmd, "CLI 安全注入命令");
    });

    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        state.activeAdapterTab = btn.dataset.tab;
        renderAdapterTab();
      });
    });

    $("btn-copy-adapter").addEventListener("click", () => copyPlain($("adapter-code").textContent, "接入配置"));
    $("btn-refresh-adapters").addEventListener("click", async () => {
      try {
        state.adapters = await callTool("app_vault_get_adapters");
        renderAdapterTab();
        toast("已重新生成 adapters/generated/ 全套配置");
      } catch (err) {
        toast(`重新生成失败: ${err.message}`, "err");
      }
    });

    const dz = $("quick-dropzone");
    ["dragenter", "dragover"].forEach((ev) => dz.addEventListener(ev, (e) => { e.preventDefault(); dz.classList.add("dragover"); }));
    ["dragleave", "drop"].forEach((ev) => dz.addEventListener(ev, (e) => { e.preventDefault(); dz.classList.remove("dragover"); }));
    dz.addEventListener("drop", (e) => quickIngestFiles(e.dataTransfer.files));
    $("quick-file-input").addEventListener("change", (e) => { quickIngestFiles(e.target.files); e.target.value = ""; });

    $("btn-save-editor").addEventListener("click", async () => {
      if (!state.editorTarget) return;
      try {
        await callTool("app_vault_save_attachment_text", {
          uuid: state.editorTarget.uuid,
          filename: state.editorTarget.filename,
          content: $("editor-textarea").value,
        });
        $("editor-modal").classList.add("hidden");
        toast("配置已加密保存，旧版已留档至 .kdbx 历史");
        await loadAllData();
        if (state.editingEntry && state.editingEntry.uuid === state.editorTarget.uuid) {
          state.editingEntry = await callTool("app_vault_get_entry", { uuid: state.editingEntry.uuid });
          renderModalAttachments(state.editingEntry);
        }
      } catch (err) {
        toast(err.message, "err");
      }
    });

    $("btn-close-modal").addEventListener("click", () => $("entry-modal").classList.add("hidden"));
    $("btn-cancel-modal").addEventListener("click", () => $("entry-modal").classList.add("hidden"));
    $("btn-close-editor").addEventListener("click", () => $("editor-modal").classList.add("hidden"));
    $("btn-cancel-editor").addEventListener("click", () => $("editor-modal").classList.add("hidden"));
    $("btn-close-history").addEventListener("click", () => $("history-modal").classList.add("hidden"));
    $("btn-close-dir").addEventListener("click", () => $("dir-modal").classList.add("hidden"));
    $("btn-cancel-dir").addEventListener("click", () => $("dir-modal").classList.add("hidden"));

    $("btn-auth-switch-dir").addEventListener("click", openDirModal);
    $("btn-switch-dir").addEventListener("click", openDirModal);

    $("btn-pick-folder").addEventListener("click", async () => {
      const btn = $("btn-pick-folder");
      btn.disabled = true;
      btn.textContent = "等待选择…";
      try {
        const res = await callTool("app_vault_pick_folder");
        if (!res.cancelled && res.path) {
          $("dir-path-input").value = res.path;
          if (res.info) renderDirInspect(res.info);
        }
      } catch (err) {
        toast(`打开系统选框失败，可手动粘贴路径: ${err.message}`, "err");
      } finally {
        btn.disabled = false;
        btn.textContent = "浏览…";
      }
    });

    $("btn-inspect-dir").addEventListener("click", async () => {
      const p = $("dir-path-input").value.trim();
      if (!p) return toast("请先选择或输入文件夹路径", "err");
      try {
        const info = await callTool("app_vault_inspect_dir", { path: p });
        $("dir-path-input").value = info.vault_dir;
        renderDirInspect(info);
      } catch (err) {
        toast(err.message, "err");
      }
    });

    $("btn-confirm-switch-dir").addEventListener("click", async () => {
      const p = $("dir-path-input").value.trim();
      if (!p) return toast("请先选择或输入文件夹路径", "err");
      try {
        const res = await callTool("app_vault_switch_dir", {
          path: p,
          copy_current_vault: $("dir-copy-current").checked,
        });
        $("dir-modal").classList.add("hidden");
        if (res.copied_from_previous) {
          toast("已复制加密主库并切换至新文件夹，请输入主密码重新解锁");
        } else if (res.has_existing_vault) {
          toast("已接管已有保险箱文件夹，请输入主密码解锁并重建本机 Agent 授权");
        } else {
          toast("已切换保存文件夹，请设置主密码初始化新主库");
        }
        await applyStatus(res);
      } catch (err) {
        toast(err.message, "err");
      }
    });

    $("btn-backup").addEventListener("click", async () => {
      const btn = $("btn-backup");
      btn.disabled = true;
      btn.textContent = "等待选择保存位置…";
      try {
        const data = await callTool("app_vault_export_backup", { save_native: true });
        if (data.cancelled) {
          toast("已取消导出备份");
          return;
        }
        if (data.saved_path) {
          toast(`加密备份已保存至：${data.saved_path}`, "ok", 6500);
          return;
        }
        if (data.content_b64) {
          triggerBase64Download(data.filename, data.content_b64);
          toast(`已导出标准加密备份 ${data.filename}`);
        }
      } catch (err) {
        toast(`导出失败: ${err.message}`, "err");
      } finally {
        btn.disabled = false;
        btn.textContent = "导出 .kdbx 备份";
      }
    });

    $("btn-lock").addEventListener("click", async () => {
      try {
        await callTool("app_vault_lock");
        showLockScreen("保险箱已手动锁定（后台已授权 Agent 不受影响）");
      } catch (err) {
        toast(`锁定失败: ${err.message}`, "err");
      }
    });

    setInterval(async () => {
      if (!state.unlocked || !state.connected || state.statusRefreshing) return;
      if (state.remainingLockSeconds > 0) {
        state.remainingLockSeconds -= 1;
        $("lock-countdown").textContent = formatCountdown(state.remainingLockSeconds);
      } else {
        await refreshStatus();
      }
    }, 1000);
  }

  function applyHostTheme(ctx) {
    if (!ctx) return;
    if (ctx.theme) applyDocumentTheme(ctx.theme);
    if (ctx.styles?.variables) applyHostStyleVariables(ctx.styles.variables);
  }

  async function boot() {
    window.addEventListener("error", (ev) => {
      reportRuntimeError("界面脚本异常", ev.error || ev.message);
    });
    window.addEventListener("unhandledrejection", (ev) => {
      reportRuntimeError("异步操作异常", ev.reason);
    });

    const submitBtn = $("auth-submit-btn");
    if (submitBtn) {
      submitBtn.disabled = true;
      submitBtn.textContent = "正在连接本地服务…";
    }

    bindEvents();

    // 按 MCP App 规范：先注册全部回调再调用 connect()
    app.ontoolinput = () => {};
    app.ontoolresult = (result) => {
      const sc = result?.structuredContent;
      if (sc?.initial_view) state.currentView = sc.initial_view;
      if (sc && typeof sc.initialized === "boolean") {
        applyStatus(sc);
      }
    };
    app.onhostcontextchanged = (ctx) => applyHostTheme(ctx);

    await app.connect();
    state.connected = true;
    if (submitBtn) submitBtn.disabled = false;
    applyHostTheme(app.getHostContext());
    await refreshStatus();
  }

  boot().catch((err) => {
    const submitBtn = $("auth-submit-btn");
    if (submitBtn) {
      submitBtn.disabled = false;
      submitBtn.textContent = "重试连接";
    }
    reportRuntimeError("连接宿主 MCP 失败", err);
  });
})();
