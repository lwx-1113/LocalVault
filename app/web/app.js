(() => {
  "use strict";

  // 兼容旧版或显式 Header 模式：默认优先由服务端 HttpOnly Cookie 认证
  const state = {
    token: sessionStorage.getItem("lv_token") || "",
    initialized: false,
    unlocked: false,
    lockEpoch: 0,
    vaultDir: "",
    vaultPath: "",
    remainingLockSeconds: 0,
    clipboardClearSeconds: 15,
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

  function toast(message, type = "ok") {
    const el = document.createElement("div");
    el.className = `toast ${type}`;
    el.textContent = message;
    $("toast-container").appendChild(el);
    setTimeout(() => el.remove(), 3400);
  }

  async function api(path, options = {}) {
    const headers = new Headers(options.headers || {});
    if (state.token) {
      headers.set("X-Vault-Token", state.token);
    }
    if (options.body && !(options.body instanceof FormData) && !headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json");
    }
    const resp = await fetch(path, { credentials: "same-origin", ...options, headers });
    if (resp.status === 423) {
      showLockScreen("超过无操作时限已自动锁定（后台已授权 Agent 不受影响）");
      throw new Error("保险箱已锁定");
    }
    const ct = resp.headers.get("content-type") || "";
    const data = ct.includes("application/json") ? await resp.json() : await resp.text();
    if (!resp.ok) {
      const msg = typeof data === "object" && data.detail ? data.detail : String(data || resp.statusText);
      throw new Error(msg);
    }
    return data;
  }

  async function downloadViaFetch(url, fallbackName) {
    const headers = new Headers();
    if (state.token) {
      headers.set("X-Vault-Token", state.token);
    }
    const resp = await fetch(url, { credentials: "same-origin", headers });
    if (resp.status === 423) {
      showLockScreen("超过无操作时限已自动锁定（后台已授权 Agent 不受影响）");
      throw new Error("保险箱已锁定");
    }
    if (!resp.ok) {
      let msg = resp.statusText;
      try {
        const j = await resp.json();
        if (j && j.detail) msg = j.detail;
      } catch (_) {}
      throw new Error(msg);
    }
    const disp = resp.headers.get("content-disposition") || "";
    const match = disp.match(/filename="([^"]+)"/i);
    const filename = (match && match[1]) ? match[1] : fallbackName;
    const blob = await resp.blob();
    const objUrl = URL.createObjectURL(blob);
    try {
      const a = document.createElement("a");
      a.href = objUrl;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
    } finally {
      setTimeout(() => URL.revokeObjectURL(objUrl), 2000);
    }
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

  async function copySensitive(text, label) {
    try {
      await navigator.clipboard.writeText(text);
      toast(`已复制 ${label}（${state.clipboardClearSeconds} 秒后自动清空剪贴板）`);
      const snap = text;
      setTimeout(async () => {
        try {
          const cur = await navigator.clipboard.readText();
          if (cur === snap) await navigator.clipboard.writeText("");
        } catch (_) {}
      }, state.clipboardClearSeconds * 1000);
    } catch (_) {
      toast("复制失败，请手动选中复制", "err");
    }
  }

  async function copyPlain(text, label) {
    try {
      await navigator.clipboard.writeText(text);
      toast(`已复制 ${label}`);
    } catch (_) {
      toast("复制失败", "err");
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

    const form = $("entry-form");
    if (form && typeof form.reset === "function") form.reset();
    if ($("f-uuid")) $("f-uuid").value = "";
    if ($("f-secret")) {
      $("f-secret").value = "";
      $("f-secret").type = "password";
    }
    if ($("f-notes")) $("f-notes").value = "";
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

  async function refreshStatus() {
    try {
      const st = await api("/api/status");
      state.initialized = st.initialized;
      state.unlocked = st.unlocked;
      state.vaultDir = st.vault_dir || "";
      state.vaultPath = st.vault_path || "";
      state.remainingLockSeconds = st.remaining_lock_seconds || 0;
      state.clipboardClearSeconds = st.clipboard_clear_seconds || 15;
      $("auth-vault-path").textContent = st.vault_dir || st.vault_path;
      $("auth-vault-path").title = st.vault_path;
      $("sidebar-vault-path").textContent = st.vault_dir || st.vault_path;
      $("sidebar-vault-path").title = st.vault_path;
      $("cnt-agent").textContent = String(st.agent_grant_count || 0);
      $("lock-countdown").textContent = formatCountdown(state.remainingLockSeconds);
      renderAuthMode();

      if (state.unlocked) {
        $("auth-screen").classList.add("hidden");
        $("app-shell").classList.remove("hidden");
        await loadAllData();
      } else {
        showLockScreen();
      }
    } catch (err) {
      $("auth-error").textContent = err.message;
      $("auth-error").classList.remove("hidden");
    }
  }

  async function loadAllData() {
    const [entriesResp, grantsResp] = await Promise.all([
      api("/api/entries"),
      api("/api/grants"),
    ]);
    state.entries = entriesResp.entries || [];
    state.grants = grantsResp.grants || [];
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
        state.adapters = await api("/api/adapters");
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

  function openEntryModal(entry = null) {
    state.editingEntry = entry;
    state.pendingFiles = [];
    $("f-pending-files").innerHTML = "";
    $("entry-form").reset();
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

  async function openTextEditor(uuid, filename) {
    const epoch = state.lockEpoch;
    try {
      const data = await api(`/api/entries/${encodeURIComponent(uuid)}/attachments/${encodeURIComponent(filename)}/text`);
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
      const url = `/api/entries/${encodeURIComponent(uuid)}/attachments/${encodeURIComponent(filename)}`;
      await downloadViaFetch(url, filename);
      toast(`已导出 ${filename}`);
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
        const created = await api("/api/entries", {
          method: "POST",
          body: JSON.stringify({
            kind: "network_config",
            title: stem,
            notes_public: `网络配置文件原件 (${file.name})`,
            agent_allowed: false,
          }),
        });
        const fd = new FormData();
        fd.append("file", file, file.name);
        await api(`/api/entries/${encodeURIComponent(created.uuid)}/attachments`, {
          method: "POST",
          body: fd,
        });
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

  // 事件绑定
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

  $("auth-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("auth-error").classList.add("hidden");
    const pwd = $("master-password").value;
    if (!state.initialized) {
      const confirmPwd = $("master-password-confirm").value;
      if (pwd !== confirmPwd) {
        $("auth-error").textContent = "两次输入的主密码不一致，请核对。";
        $("auth-error").classList.remove("hidden");
        return;
      }
    }
    try {
      const endpoint = state.initialized ? "/api/vault/unlock" : "/api/vault/init";
      const res = await api(endpoint, { method: "POST", body: JSON.stringify({ master_password: pwd }) });
      if (state.initialized && res.resynced_grants > 0) {
        toast(`保险箱已解锁，并已为本机自动重建 ${res.resynced_grants} 条 Agent 安全授权`);
      } else {
        toast(state.initialized ? "保险箱已解锁" : "加密主库初始化成功");
      }
      await refreshStatus();
    } catch (err) {
      $("auth-error").textContent = err.message;
      $("auth-error").classList.remove("hidden");
    }
  });

  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".nav-item").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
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
        const fd = new FormData();
        fd.append("file", f, f.name);
        try {
          await api(`/api/entries/${encodeURIComponent(state.editingEntry.uuid)}/attachments`, { method: "POST", body: fd });
          toast(`已加密上传 ${f.name}`);
        } catch (err) {
          toast(`上传失败: ${err.message}`, "err");
        }
      }
      state.editingEntry = await api(`/api/entries/${encodeURIComponent(state.editingEntry.uuid)}`);
      renderModalAttachments(state.editingEntry);
      await loadAllData();
    } else {
      state.pendingFiles.push(...files);
      $("f-pending-files").innerHTML = state.pendingFiles
        .map((f) => `<span class="chip file-chip mono">📎 待上传: ${escapeHtml(f.name)}</span>`).join("");
    }
    e.target.value = "";
  });

  $("entry-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const uuid = $("f-uuid").value;
    const kind = $("f-kind").value;
    const urlVal = $("f-url").value.trim();
    const payload = {
      kind,
      title: $("f-title").value.trim(),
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
      let saved;
      if (uuid) {
        delete payload.kind;
        saved = await api(`/api/entries/${encodeURIComponent(uuid)}`, {
          method: "PUT",
          body: JSON.stringify(payload),
        });
      } else {
        saved = await api("/api/entries", {
          method: "POST",
          body: JSON.stringify(payload),
        });
        for (const f of state.pendingFiles) {
          const fd = new FormData();
          fd.append("file", f, f.name);
          await api(`/api/entries/${encodeURIComponent(saved.uuid)}/attachments`, { method: "POST", body: fd });
        }
      }
      $("entry-modal").classList.add("hidden");
      toast(uuid ? "已保存修改并同步授权状态" : "已安全存入加密主库");
      await loadAllData();
    } catch (err) {
      toast(err.message, "err");
    }
  });

  $("btn-delete-entry").addEventListener("click", async () => {
    if (!state.editingEntry) return;
    if (!confirm(`确定永久删除「${state.editingEntry.title}」并撤销其 Agent 授权吗？`)) return;
    try {
      await api(`/api/entries/${encodeURIComponent(state.editingEntry.uuid)}`, { method: "DELETE" });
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
      const data = await api(`/api/entries/${encodeURIComponent(state.editingEntry.uuid)}/history`);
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
      downloadAttachment(state.editingEntry.uuid, file);
    } else if (e.target.classList.contains("modal-att-del")) {
      if (!confirm(`确认删除附件 ${file}？`)) return;
      await api(`/api/entries/${encodeURIComponent(state.editingEntry.uuid)}/attachments/${encodeURIComponent(file)}`, { method: "DELETE" });
      state.editingEntry = await api(`/api/entries/${encodeURIComponent(state.editingEntry.uuid)}`);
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
        const detail = await api(`/api/entries/${encodeURIComponent(uuid)}`);
        if (!state.unlocked || epoch !== state.lockEpoch) return;
        await copySensitive(detail.secret || "", detail.title);
      } else if (btn.classList.contains("act-edit")) {
        const detail = await api(`/api/entries/${encodeURIComponent(uuid)}`);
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
      await api(`/api/entries/${encodeURIComponent(uuid)}/grant`, {
        method: "POST",
        body: JSON.stringify({ allowed }),
      });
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

  $("btn-copy-adapter").addEventListener("click", () => {
    copyPlain($("adapter-code").textContent, "接入配置");
  });

  $("btn-refresh-adapters").addEventListener("click", async () => {
    state.adapters = await api("/api/adapters");
    renderAdapterTab();
    toast("已重新生成 adapters/generated/ 全套配置");
  });

  // 拖拽收纳区
  const dz = $("quick-dropzone");
  ["dragenter", "dragover"].forEach((ev) => dz.addEventListener(ev, (e) => { e.preventDefault(); dz.classList.add("dragover"); }));
  ["dragleave", "drop"].forEach((ev) => dz.addEventListener(ev, (e) => { e.preventDefault(); dz.classList.remove("dragover"); }));
  dz.addEventListener("drop", (e) => quickIngestFiles(e.dataTransfer.files));
  $("quick-file-input").addEventListener("change", (e) => { quickIngestFiles(e.target.files); e.target.value = ""; });

  // 在线编辑器保存
  $("btn-save-editor").addEventListener("click", async () => {
    if (!state.editorTarget) return;
    try {
      await api(
        `/api/entries/${encodeURIComponent(state.editorTarget.uuid)}/attachments/${encodeURIComponent(state.editorTarget.filename)}/text`,
        { method: "PUT", body: JSON.stringify({ content: $("editor-textarea").value }) }
      );
      $("editor-modal").classList.add("hidden");
      toast("配置已加密保存，旧版已留档至 .kdbx 历史");
      await loadAllData();
      if (state.editingEntry && state.editingEntry.uuid === state.editorTarget.uuid) {
        state.editingEntry = await api(`/api/entries/${encodeURIComponent(state.editingEntry.uuid)}`);
        renderModalAttachments(state.editingEntry);
      }
    } catch (err) {
      toast(err.message, "err");
    }
  });

  // 关闭弹窗
  $("btn-close-modal").addEventListener("click", () => $("entry-modal").classList.add("hidden"));
  $("btn-cancel-modal").addEventListener("click", () => $("entry-modal").classList.add("hidden"));
  $("btn-close-editor").addEventListener("click", () => $("editor-modal").classList.add("hidden"));
  $("btn-cancel-editor").addEventListener("click", () => $("editor-modal").classList.add("hidden"));
  $("btn-close-history").addEventListener("click", () => $("history-modal").classList.add("hidden"));
  $("btn-close-dir").addEventListener("click", () => $("dir-modal").classList.add("hidden"));
  $("btn-cancel-dir").addEventListener("click", () => $("dir-modal").classList.add("hidden"));

  // 保存文件夹选择与切换（程序层与保存层解耦）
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

  $("btn-auth-switch-dir").addEventListener("click", openDirModal);
  $("btn-switch-dir").addEventListener("click", openDirModal);

  $("btn-pick-folder").addEventListener("click", async () => {
    try {
      const res = await api("/api/vault/pick-folder", { method: "POST" });
      if (!res.cancelled && res.path) {
        $("dir-path-input").value = res.path;
        if (res.info) renderDirInspect(res.info);
      }
    } catch (err) {
      toast(`打开系统选框失败，可手动粘贴路径: ${err.message}`, "err");
    }
  });

  $("btn-inspect-dir").addEventListener("click", async () => {
    const p = $("dir-path-input").value.trim();
    if (!p) return toast("请先选择或输入文件夹路径", "err");
    try {
      const info = await api("/api/vault/inspect-dir", { method: "POST", body: JSON.stringify({ path: p }) });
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
      const res = await api("/api/vault/switch-dir", {
        method: "POST",
        body: JSON.stringify({ path: p, copy_current_vault: $("dir-copy-current").checked }),
      });
      $("dir-modal").classList.add("hidden");
      if (res.copied_from_previous) {
        toast("已复制加密主库并切换至新文件夹，请输入主密码重新解锁");
      } else if (res.has_existing_vault) {
        toast("已接管已有保险箱文件夹，请输入主密码解锁并重建本机 Agent 授权");
      } else {
        toast("已切换保存文件夹，请设置主密码初始化新主库");
      }
      await refreshStatus();
    } catch (err) {
      toast(err.message, "err");
    }
  });

  // 顶部与侧边栏安全操作
  $("btn-backup").addEventListener("click", async () => {
    try {
      await downloadViaFetch("/api/vault/backup", "vault_backup.kdbx");
      toast("已导出标准 .kdbx 加密备份副本");
    } catch (err) {
      toast(`导出备份失败: ${err.message}`, "err");
    }
  });

  $("btn-lock").addEventListener("click", async () => {
    await api("/api/vault/lock", { method: "POST" });
    showLockScreen("保险箱已手动锁定（后台已授权 Agent 不受影响）");
  });

  $("btn-shutdown").addEventListener("click", async () => {
    if (!confirm("确认停止本地管理面板服务？（不影响后台 MCP 按需拉起与已授权 DPAPI 条目）")) return;
    try {
      await api("/api/shutdown", { method: "POST" });
      document.body.innerHTML = `<div style="display:flex;align-items:center;justify-content:center;min-height:100vh;color:#94a3b8;font-family:sans-serif">LocalVault 本地管理面板已安全关闭，可直接关闭此窗口。</div>`;
    } catch (_) {}
  });

  // 自动锁定倒计时轮询
  setInterval(async () => {
    if (!state.unlocked) return;
    if (state.remainingLockSeconds > 0) {
      state.remainingLockSeconds -= 1;
      $("lock-countdown").textContent = formatCountdown(state.remainingLockSeconds);
    } else {
      await refreshStatus();
    }
  }, 1000);

  refreshStatus();
})();
