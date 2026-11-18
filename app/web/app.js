const $ = (id) => document.getElementById(id);

let currentVersion = 0;
let pollTimer = null;

const STATUS_LABEL = {
  free: "空闲",
  offered: "已预留 (OFFER)",
  bound: "已确认 (ACK)",
  declined: "隔离中 (DECLINE)",
};

const ACTION_LABEL = {
  DHCPOFFER: "已返回 OFFER",
  DHCPACK: "已返回 ACK",
  DHCPNAK: "已返回 NAK（地址不可用）",
};

function setHealth(ok, text) {
  const el = $("health");
  el.textContent = text;
  el.className = "health " + (ok ? "ok" : "bad");
}

function fmtRemaining(sec) {
  if (sec <= 0) return "0s";
  const m = Math.floor(sec / 60);
  const s = sec % 60;
  return m > 0 ? `${m}m ${String(s).padStart(2, "0")}s` : `${s}s`;
}

function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));
}

function renderPool(state) {
  const { config, stats, leases } = state;
  const byIp = new Map(leases.map((l) => [l.ip, l]));
  const start = ipToInt(config.pool_start);
  const end = ipToInt(config.pool_end);
  const chips = [];
  for (let n = start; n <= end; n++) {
    const ip = intToIp(n);
    const lease = byIp.get(ip);
    const status = lease ? lease.status : "free";
    let meta = STATUS_LABEL[status];
    if (lease) {
      const who = lease.hostname || lease.client_mac || lease.client_key;
      meta += ` · ${who} · ${fmtRemaining(lease.remaining_seconds)}`;
    }
    chips.push(`<div class="chip ${status}"><span class="ip">${esc(ip)}</span><span class="meta">${esc(meta)}</span></div>`);
  }
  $("pool").innerHTML = chips.join("");
  $("config").innerHTML = [
    `<span>范围 <b>${esc(config.pool_start)} – ${esc(config.pool_end)}</b></span>`,
    `<span>子网 <b>${esc(config.subnet_mask)}</b></span>`,
    `<span>路由 <b>${esc(config.router)}</b></span>`,
    `<span>服务器 <b>${esc(config.server_id)}</b></span>`,
    `<span>租期 <b>${config.lease_time}s</b></span>`,
    `<span>OFFER 有效 <b>${config.offer_ttl}s</b></span>`,
    `<span>UDP <b>${config.udp_port}</b></span>`,
    `<span>空闲 <b>${stats.free}/${stats.pool_size}</b></span>`,
  ].join("");
}

function ipToInt(ip) {
  return ip.split(".").reduce((acc, part) => acc * 256 + Number(part), 0);
}
function intToIp(n) {
  return [24, 16, 8, 0].map((shift) => Math.floor(n / 2 ** shift) % 256).join(".");
}

function renderLeases(leases) {
  $("lease-count").textContent = `${leases.length} 条`;
  if (!leases.length) {
    $("leases").innerHTML = `<tr><td colspan="8" class="empty">暂无预留或租约</td></tr>`;
    return;
  }
  $("leases").innerHTML = leases.map((l) => `
    <tr>
      <td>${esc(l.ip)}</td>
      <td><span class="tag ${esc(l.status)}">${esc(STATUS_LABEL[l.status] || l.status)}</span></td>
      <td>${esc(l.client_key)}</td>
      <td>${esc(l.client_mac || "—")}</td>
      <td>${esc(l.hostname || "—")}</td>
      <td>${l.boot_version_id ? `<code title="${esc(l.boot_version_id)}">${esc(l.boot_version_id.slice(0, 8))}</code>` : "—"}</td>
      <td>${esc(fmtRemaining(l.remaining_seconds))}</td>
      <td>${esc(l.updated_at)}</td>
    </tr>`).join("");
}

function shortId(id) {
  return id ? id.slice(0, 8) : "—";
}

function fmtSize(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / 1024 / 1024).toFixed(2)} MiB`;
}

function renderBoot(boot) {
  const current = $("boot-current");
  if (!boot || !boot.versions.length) {
    current.innerHTML = `<span class="status">尚未发布任何启动版本；带 HTTPClient 标识的设备此时不会收到选项 67。</span>`;
  } else if (boot.current_version_id) {
    const v = boot.versions.find((item) => item.version_id === boot.current_version_id);
    current.innerHTML = v
      ? `<span>现行版：<code>${esc(shortId(v.version_id))}</code> · ${esc(v.filename)} · ${esc(fmtSize(v.size))} · <a href="${esc(v.url)}" target="_blank" rel="noopener">下载验证</a></span>`
      : "";
  } else {
    current.innerHTML = `<span class="status">已有版本但未设置现行版，请点“切换为现行版”。</span>`;
  }

  const body = $("boot-versions");
  if (!boot || !boot.versions.length) {
    body.innerHTML = `<tr><td colspan="7" class="empty">暂无版本</td></tr>`;
    return;
  }
  body.innerHTML = boot.versions.map((v) => {
    const actions = [
      `<a href="${esc(v.url)}" target="_blank" rel="noopener">下载</a>`,
    ];
    if (!v.is_current) {
      actions.push(`<a href="#" class="boot-activate" data-id="${esc(v.version_id)}">切换为现行版</a>`);
    }
    if (v.is_current || v.active_leases > 0) {
      actions.push(`<span class="status" title="${v.is_current ? "现行版不可删除" : "仍有有效预留/租约引用"}">删除受限</span>`);
    } else {
      actions.push(`<a href="#" class="boot-delete" data-id="${esc(v.version_id)}">删除</a>`);
    }
    return `
    <tr class="${v.is_current ? "boot-current-row" : ""}">
      <td><code title="${esc(v.version_id)}">${esc(shortId(v.version_id))}${v.is_current ? " ★" : ""}</code></td>
      <td>${esc(v.filename)}</td>
      <td>${esc(fmtSize(v.size))}</td>
      <td><code class="sha">${esc(v.sha256.slice(0, 16))}…</code></td>
      <td>${v.active_leases > 0 ? `${v.active_leases} 条` : "—"}</td>
      <td>${esc(v.created_at)}</td>
      <td class="boot-actions">${actions.join(" · ")}</td>
    </tr>`;
  }).join("");
}

function renderEvents(events) {
  if (!events.length) {
    $("events").innerHTML = `<tr><td colspan="6" class="empty">暂无事件</td></tr>`;
    return;
  }
  $("events").innerHTML = events.map((e) => `
    <tr>
      <td>${esc(e.at)}</td>
      <td>${esc(e.category)}</td>
      <td>${esc(e.message_type || "—")}</td>
      <td>${esc(e.ip || "—")}</td>
      <td>${esc(e.client_key || "—")}</td>
      <td class="detail">${esc(JSON.stringify(e.detail))}</td>
    </tr>`).join("");
}

async function refresh() {
  try {
    const res = await fetch("/api/state?ts=" + Date.now(), { cache: "no-store" });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const state = await res.json();
    currentVersion = state.version;
    setHealth(true, `服务正常 · UDP ${state.config.udp_port} · 空闲 ${state.stats.free}/${state.stats.pool_size}`);
    renderPool(state);
    renderLeases(state.leases);
    renderEvents(state.events);
    renderBoot(state.boot);
  } catch (err) {
    setHealth(false, "服务不可达: " + err.message);
  }
}

async function longPoll() {
  try {
    const res = await fetch(`/api/state/wait?after=${currentVersion}`, { cache: "no-store" });
    if (res.ok) {
      const data = await res.json();
      if (data.version !== currentVersion) refresh();
    }
  } catch (_) {
    /* retry below */
  } finally {
    clearTimeout(pollTimer);
    pollTimer = setTimeout(longPoll, 1500);
  }
}

function updateTargetFields() {
  const custom = $("target").value === "custom";
  $("target_host").disabled = !custom;
  $("target_port").disabled = !custom;
}

function updateActionFields() {
  const kind = $("kind").value;
  const request = kind === "REQUEST";
  const release = kind === "RELEASE";
  $("requested_ip").disabled = !request;
  $("ciaddr").disabled = !(request || release);
}

function formBody() {
  const xidRaw = $("xid").value.trim();
  const portRaw = $("target_port").value.trim();
  const body = {
    kind: $("kind").value,
    mac: $("mac").value.trim(),
    hostname: $("hostname").value.trim() || null,
    requested_ip: $("requested_ip").value.trim() || null,
    ciaddr: $("ciaddr").value.trim() || null,
    server_id: $("server_id").value.trim() || null,
    use_client_id: $("use_client_id").checked,
    http_client: $("http_client").checked,
    target: $("target").value,
  };
  if (xidRaw) body.xid = Number(xidRaw);
  if (body.target === "custom") {
    body.target_host = $("target_host").value.trim();
    body.target_port = portRaw ? Number(portRaw) : null;
  }
  return body;
}

async function sendPacket(body) {
  const status = $("sim-status");
  const buttons = document.querySelectorAll("#sim-form button");
  buttons.forEach((b) => (b.disabled = true));
  status.textContent = "发送中…";
  try {
    const res = await fetch("/api/simulate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
    status.textContent = data.action
      ? ACTION_LABEL[data.action] || data.action
      : data.note;
    const box = $("sim-result");
    box.classList.remove("hidden");
    box.textContent = JSON.stringify(
      {
        目标: data.target,
        说明: data.note,
        动作: data.action,
        响应: data.reply,
        发送报文: data.sent_hex,
      },
      null,
      2
    );
    refresh();
  } catch (err) {
    status.textContent = "失败: " + err.message;
  } finally {
    buttons.forEach((b) => (b.disabled = false));
  }
}

$("kind").addEventListener("change", updateActionFields);
$("target").addEventListener("change", updateTargetFields);
$("sim-form").addEventListener("submit", (e) => {
  e.preventDefault();
  sendPacket(formBody());
});
$("quick-discover").addEventListener("click", () => {
  $("kind").value = "DISCOVER";
  updateActionFields();
  sendPacket(formBody());
});

updateTargetFields();
updateActionFields();
refresh().then(() => longPoll());
setInterval(refresh, 10000);

// -- HTTP boot-file publishing -------------------------------------------

$("boot-upload-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const fileInput = $("boot-file");
  const status = $("boot-upload-status");
  if (!fileInput.files.length) {
    status.textContent = "失败: 请选择文件";
    return;
  }
  const file = fileInput.files[0];
  const form = new FormData();
  form.append("payload", file);
  form.append("filename", $("boot-filename").value.trim() || file.name);
  form.append("activate", $("boot-activate").checked ? "true" : "false");
  const button = e.target.querySelector("button[type=submit]");
  button.disabled = true;
  status.textContent = "上传中…";
  try {
    const res = await fetch("/api/boot/versions", { method: "POST", body: form });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
    status.textContent = data.is_current
      ? `已发布并切换为现行版：${data.version_id.slice(0, 8)}`
      : `已发布（未切换）：${data.version_id.slice(0, 8)}`;
    fileInput.value = "";
    $("boot-filename").value = "";
    refresh();
  } catch (err) {
    status.textContent = "失败: " + err.message;
  } finally {
    button.disabled = false;
  }
});

$("boot-versions").addEventListener("click", async (e) => {
  const activateLink = e.target.closest(".boot-activate");
  const deleteLink = e.target.closest(".boot-delete");
  if (!activateLink && !deleteLink) return;
  e.preventDefault();
  const id = (activateLink || deleteLink).dataset.id;
  try {
    if (activateLink) {
      const res = await fetch(`/api/boot/versions/${encodeURIComponent(id)}/activate`, {
        method: "POST",
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
    } else {
      if (!window.confirm(`确认删除版本 ${id.slice(0, 8)}？仍有引用的版本会被拒绝。`)) return;
      const res = await fetch(`/api/boot/versions/${encodeURIComponent(id)}`, {
        method: "DELETE",
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
    }
    refresh();
  } catch (err) {
    window.alert("操作失败: " + err.message);
  }
});
