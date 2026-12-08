(() => {
  "use strict";

  const state = {
    snap: null,
    sortKey: "score",
    sortDir: "desc",
    search: "",
    onlyActive: true,
    ssdEatersOnly: false,
    hideKernel: false,
    elevatingOut: false,
    chartPoints: [],
  };

  const els = {
    osBadge: document.getElementById("osBadge"),
    elevBadge: document.getElementById("elevBadge"),
    elevateBtn: document.getElementById("elevateBtn"),
    selfOverhead: document.getElementById("selfOverhead"),
    connStatus: document.getElementById("connStatus"),
    idleSelect: document.getElementById("idleSelect"),
    intervalSelect: document.getElementById("intervalSelect"),
    forceIdleBtn: document.getElementById("forceIdleBtn"),
    quitBtn: document.getElementById("quitBtn"),
    kpiWriteLabel: document.getElementById("kpiWriteLabel"),
    kpiWriteRate: document.getElementById("kpiWriteRate"),
    kpiSessionWrite: document.getElementById("kpiSessionWrite"),
    kpiReadLabel: document.getElementById("kpiReadLabel"),
    kpiReadRate: document.getElementById("kpiReadRate"),
    kpiProcCount: document.getElementById("kpiProcCount"),
    kpiIdleState: document.getElementById("kpiIdleState"),
    kpiIdleSub: document.getElementById("kpiIdleSub"),
    kpiFlagged: document.getElementById("kpiFlagged"),
    kpiWatchSub: document.getElementById("kpiWatchSub"),
    drivesBar: document.getElementById("drivesBar"),
    suspectCountBadge: document.getElementById("suspectCountBadge"),
    suspectList: document.getElementById("suspectList"),
    allowlistBar: document.getElementById("allowlistBar"),
    eventFeed: document.getElementById("eventFeed"),
    searchInput: document.getElementById("searchInput"),
    ssdEatersOnlyCheck: document.getElementById("ssdEatersOnlyCheck"),
    onlyActiveCheck: document.getElementById("onlyActiveCheck"),
    hideKernelCheck: document.getElementById("hideKernelCheck"),
    procTableBody: document.getElementById("procTableBody"),
    chartCanvas: document.getElementById("throughputChart"),
    chartTooltip: document.getElementById("chartTooltip"),
    inspectModal: document.getElementById("inspectModal"),
    modalTitle: document.getElementById("modalTitle"),
    modalSub: document.getElementById("modalSub"),
    modalBody: document.getElementById("modalBody"),
    closeModalBtn: document.getElementById("closeModalBtn"),
    toast: document.getElementById("toast"),
  };

  function fmtBytes(bytes) {
    if (bytes === null || bytes === undefined || Number.isNaN(bytes)) return "—";
    let b = Number(bytes);
    const sign = b < 0 ? "-" : "";
    b = Math.abs(b);
    const units = ["B", "KB", "MB", "GB", "TB"];
    let i = 0;
    while (b >= 1024 && i < units.length - 1) {
      b /= 1024;
      i++;
    }
    return `${sign}${i === 0 ? Math.round(b) : b.toFixed(1)} ${units[i]}`;
  }

  function fmtRate(bps) {
    return `${fmtBytes(bps)}/s`;
  }

  function fmtTime(ts) {
    if (!ts) return "";
    return new Date(ts * 1000).toLocaleTimeString();
  }

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  let toastTimer = null;
  function showToast(msg) {
    els.toast.textContent = msg;
    els.toast.classList.remove("hidden");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => els.toast.classList.add("hidden"), 4500);
  }

  async function postJson(url, payload) {
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    return res.json();
  }

  async function triggerElevation() {
    try {
      const data = await postJson("/api/elevate", {});
      if (data.launched) {
        state.elevatingOut = true;
      }
      showToast(data.message || "Elevation requested.");
    } catch (_e) {
      showToast("Could not request elevation.");
    }
  }

  async function toggleAllowlist(name, allow) {
    await postJson("/api/allowlist", { name, allow });
    showToast(allow === false ? `Removed ${name} from allowlist` : `Allowlisted ${name}`);
  }

  async function inspectProcess(pid, nameHint) {
    els.modalTitle.textContent = `Inspecting ${nameHint || "Process"} (PID ${pid})`;
    els.modalSub.textContent = "Reading executable metadata, command line, and active disk files...";
    els.modalBody.innerHTML = `<div class="empty-state">Probing process handles and measuring file changes...</div>`;
    els.inspectModal.classList.remove("hidden");

    try {
      const res = await fetch(`/api/process/${pid}/inspect`);
      const data = await res.json();

      els.modalTitle.textContent = `${data.name} (PID ${data.pid})`;
      els.modalSub.textContent = data.elevated ? "Elevated Kernel / Handle Inspection" : "Standard Inspection";

      const parts = [];
      parts.push(`
        <div class="meta-box">
          <div class="meta-line"><span class="meta-k">Executable</span><span class="mono">${esc(data.exe_path || "Unavailable")}</span></div>
          <div class="meta-line"><span class="meta-k">Command Line</span><span class="mono">${esc(data.cmdline || "Unavailable")}</span></div>
          <div class="meta-line"><span class="meta-k">Parent</span><span class="mono">${esc(data.parent_name || "Unknown")} (PPID ${data.ppid})</span></div>
        </div>
      `);

      if (data.needs_elevation && !data.elevated) {
        parts.push(`
          <div class="notice-banner">
            <span>${esc(data.message)}</span>
            <button id="modalElevateBtn" class="btn btn-sm btn-accent">Enable Kernel Mode (Admin)</button>
          </div>
        `);
      } else {
        parts.push(`<div class="panel-sub">${esc(data.message)}</div>`);
      }

      if (data.files && data.files.length > 0) {
        const rows = data.files
          .map((f) => {
            const active = f.mtime_changed || f.delta_bytes !== 0;
            const badges = [];
            if (active) {
              const deltaTxt = f.delta_bytes !== 0 ? ` (${f.delta_bytes > 0 ? "+" : ""}${fmtBytes(f.delta_bytes)})` : "";
              badges.push(`<span class="chip chip-crit">ACTIVE${esc(deltaTxt)}</span>`);
            }
            if (f.is_log_like) badges.push(`<span class="chip chip-warn">LOG/CACHE</span>`);
            if (f.access_mode === "etw_write") {
              badges.push(`<span class="chip chip-ssd">ETW DISK</span>`);
            } else if (f.access_mode === "write" || f.access_mode === "read_write") {
              badges.push(`<span class="chip chip-info">${esc(f.access_mode.toUpperCase())}</span>`);
            } else {
              badges.push(`<span class="chip chip-muted">${esc(f.access_mode)}</span>`);
            }
            if (f.size_bytes !== null) {
              badges.push(`<span class="chip chip-muted mono">${fmtBytes(f.size_bytes)}</span>`);
            }
            return `
              <div class="file-item ${active ? "changed" : ""}">
                <span class="file-path">${esc(f.path)}</span>
                <div class="file-badges">${badges.join("")}</div>
              </div>
            `;
          })
          .join("");
        parts.push(`<div class="files-list">${rows}</div>`);
      }

      els.modalBody.innerHTML = parts.join("");
      const mElev = document.getElementById("modalElevateBtn");
      if (mElev) mElev.addEventListener("click", triggerElevation);
    } catch (e) {
      els.modalBody.innerHTML = `<div class="empty-state">Failed to inspect process: ${esc(e.message)}</div>`;
    }
  }

  function renderHeaderAndKpis(snap) {
    const { meta, summary, settings } = snap;
    els.osBadge.textContent = `${meta.os} ${meta.release} · ${meta.hostname}`;
    if (meta.telemetry_mode === "etw_disk") {
      els.elevBadge.textContent = meta.telemetry_label || "Kernel ETW Disk (Resmon Accuracy)";
      els.elevBadge.className = "chip chip-ok";
      els.elevateBtn.classList.add("hidden");
    } else if (meta.elevated) {
      els.elevBadge.textContent = meta.telemetry_label || "Elevated (Admin/Root)";
      els.elevBadge.className = "chip chip-ok";
      els.elevateBtn.classList.add("hidden");
    } else {
      const hint = meta.unreadable_processes > 0 ? ` · ${meta.unreadable_processes} root PIDs hidden` : "";
      els.elevBadge.textContent = `${meta.telemetry_label || "Standard Mode"}${hint}`;
      els.elevBadge.className = "chip chip-warn";
      els.elevateBtn.classList.remove("hidden");
    }

    els.selfOverhead.textContent = `Self writes: ${fmtRate(meta.self_write_bps)} (${fmtBytes(meta.self_session_write_bytes)} session)`;

    const hasPhys = summary.physical_write_bps !== null && summary.physical_write_bps !== undefined;
    if (hasPhys) {
      els.kpiWriteLabel.textContent = "Physical SSD Write Rate";
      els.kpiWriteRate.textContent = fmtRate(summary.physical_write_bps);
      const act = summary.physical_active_percent ?? 0;
      const wops = summary.physical_write_ops_sec ?? 0;
      const procTag = meta.telemetry_mode === "etw_disk" ? "ETW Disk" : "Logical";
      els.kpiSessionWrite.textContent = `${act.toFixed(0)}% SSD active · ${wops.toFixed(0)} IOPS · ${procTag} ${fmtRate(summary.total_write_bps)}`;

      els.kpiReadLabel.textContent = "Physical SSD Read Rate";
      els.kpiReadRate.textContent = fmtRate(summary.physical_read_bps ?? summary.total_read_bps);
      els.kpiProcCount.textContent = `${summary.process_count} processes · ${fmtBytes(summary.session_write_bytes)} session`;
    } else {
      els.kpiWriteLabel.textContent = "Process Write Rate";
      els.kpiWriteRate.textContent = fmtRate(summary.total_write_bps);
      els.kpiSessionWrite.textContent = `Session total: ${fmtBytes(summary.session_write_bytes)}`;

      els.kpiReadLabel.textContent = "Process Read Rate";
      els.kpiReadRate.textContent = fmtRate(summary.total_read_bps);
      els.kpiProcCount.textContent = `${summary.process_count} processes tracked`;
    }

    const idleCard = els.kpiIdleState.closest(".kpi-card");
    if (summary.is_idle) {
      els.kpiIdleState.textContent = settings.force_idle_mode ? "IDLE (SIMULATED)" : "USER IDLE";
      els.kpiIdleState.style.color = "#fbbf24";
      idleCard.classList.add("is-idle");
    } else {
      els.kpiIdleState.textContent = "ACTIVE";
      els.kpiIdleState.style.color = "#34d399";
      idleCard.classList.remove("is-idle");
    }
    els.kpiIdleSub.textContent =
      summary.user_idle_seconds === null
        ? "OS idle timer unavailable"
        : `Last input: ${summary.user_idle_seconds.toFixed(0)}s ago (threshold ${settings.idle_threshold_s}s)`;

    const alertCard = els.kpiFlagged.closest(".kpi-card");
    const eaters = summary.ssd_eater_count || 0;
    els.kpiFlagged.textContent = `${summary.flagged_count}`;
    els.kpiWatchSub.textContent = `${eaters} SSD eater${eaters === 1 ? "" : "s"} · ${summary.watch_count} watch`;
    alertCard.classList.toggle("has-crit", summary.flagged_count > 0 || eaters > 0);

    if (document.activeElement !== els.idleSelect) {
      const match = [...els.idleSelect.options].find((o) => Number(o.value) === Number(settings.idle_threshold_s));
      if (match) els.idleSelect.value = match.value;
    }
    if (document.activeElement !== els.intervalSelect) {
      const match = [...els.intervalSelect.options].find((o) => Number(o.value) === Number(settings.sample_interval_s));
      if (match) els.intervalSelect.value = match.value;
    }
    els.forceIdleBtn.textContent = `Simulate Idle: ${settings.force_idle_mode ? "ON" : "OFF"}`;
    els.forceIdleBtn.className = `btn btn-sm ${settings.force_idle_mode ? "btn-active-warn" : "btn-ghost"}`;
  }

  function renderDrives(drives) {
    if (!drives || !drives.length) {
      els.drivesBar.innerHTML = "";
      return;
    }
    els.drivesBar.innerHTML = drives
      .map((d) => {
        const activePct = d.active_percent || 0;
        const high = d.used_percent >= 88 || activePct >= 75 ? "high" : "";
        const mediaChip = d.media_type ? `<span class="chip chip-info">${esc(d.media_type)}</span>` : "";
        const activeChip = activePct > 0 ? `<span class="chip ${activePct >= 50 ? "chip-crit" : "chip-warn"} mono">${activePct.toFixed(0)}% active</span>` : "";
        const throughput =
          d.write_bps > 0 || d.read_bps > 0 || d.write_ops_sec > 0
            ? `W ${fmtRate(d.write_bps)} (${(d.write_ops_sec || 0).toFixed(0)} IOPS) · R ${fmtRate(d.read_bps)}`
            : `${fmtBytes(d.used_bytes)} / ${fmtBytes(d.total_bytes)}`;
        const subtitle = d.model ? `${d.model}` : `${d.label}`;
        return `
          <div class="drive-card" title="${esc(subtitle)}">
            <div class="drive-top">
              <span class="drive-mount">${esc(d.mount)} ${mediaChip} ${activeChip}</span>
              <span class="drive-meta mono">${esc(d.filesystem)} · ${d.used_percent}% full</span>
            </div>
            <div class="drive-model">${esc(subtitle)}</div>
            <div class="drive-bar"><div class="drive-bar-fill ${high}" style="width:${Math.min(100, d.used_percent)}%"></div></div>
            <div class="drive-foot mono">
              <span>${fmtBytes(d.free_bytes)} free</span>
              <span>${throughput}</span>
            </div>
          </div>
        `;
      })
      .join("");
  }

  function renderSuspects(snap) {
    const suspects = snap.processes.filter((p) => p.severity !== "normal" || p.is_ssd_eater);
    els.suspectCountBadge.textContent = `${suspects.length} flagged`;
    els.suspectCountBadge.className = `chip ${
      suspects.some((s) => s.severity === "critical" || s.is_ssd_eater)
        ? "chip-crit"
        : suspects.length
        ? "chip-warn"
        : "chip-muted"
    }`;

    if (!suspects.length) {
      els.suspectList.innerHTML = `<div class="empty-state">No SSD eaters or bad-acting processes detected right now. Keep running or toggle <strong>Simulate Idle</strong> to test idle-writer detection.</div>`;
    } else {
      els.suspectList.innerHTML = suspects
        .map((p) => {
          const sevChip =
            p.severity === "critical"
              ? "chip-crit"
              : p.severity === "warning"
              ? "chip-warn"
              : "chip-info";
          const eaterChip = p.is_ssd_eater ? `<span class="chip chip-ssd">SSD EATER</span>` : "";
          const driveChips = (p.target_drives || [])
            .map((d) => `<span class="chip chip-info mono">${esc(d)}</span>`)
            .join("");
          const tags = p.tags
            .filter((t) => t !== "SSD_EATER")
            .map((t) => `<span class="chip chip-muted">${esc(t)}</span>`)
            .join("");
          const reasons = p.reasons.map((r) => `<li>${esc(r)}</li>`).join("");
          const activeFilesHtml =
            p.active_files && p.active_files.length
              ? `<div class="suspect-files mono">Writing: ${p.active_files.slice(0, 2).map(esc).join(" &middot; ")}</div>`
              : "";
          return `
            <div class="suspect-card ${esc(p.severity)} ${p.is_ssd_eater ? "is-eater" : ""}">
              <div class="suspect-head">
                <div class="suspect-title">
                  <span class="chip ${sevChip}">${esc(p.severity.toUpperCase())} &middot; ${p.score}</span>
                  ${eaterChip}
                  <span>${esc(p.name)}</span>
                  <span class="mono chip chip-muted">PID ${p.pid}</span>
                  ${driveChips}
                  ${tags}
                </div>
                <div class="suspect-actions">
                  <button class="btn btn-sm btn-accent" data-inspect-pid="${p.pid}" data-inspect-name="${esc(p.name)}">Inspect Files</button>
                  <button class="btn btn-sm btn-ghost" data-allow-name="${esc(p.name)}">Allowlist</button>
                </div>
              </div>
              <div class="suspect-metrics mono">
                <span>Now: <strong>${fmtRate(p.write_bps)}</strong></span>
                <span>1m Avg: <strong>${fmtRate(p.avg_write_bps_1m)}</strong></span>
                <span>SSD Share: <strong>${(p.ssd_share_pct || 0).toFixed(0)}%</strong></span>
                <span>Est: <strong>${p.projected_gb_day.toFixed(1)} GB/day</strong></span>
                <span>Idle: <strong>${fmtBytes(p.idle_write_bytes)}</strong></span>
                <span>Duty: <strong>${Math.round(p.write_duty_cycle * 100)}%</strong></span>
              </div>
              ${reasons ? `<ul class="suspect-reasons">${reasons}</ul>` : ""}
              ${activeFilesHtml}
            </div>
          `;
        })
        .join("");
    }

    const allow = snap.settings.allowlist || [];
    if (allow.length) {
      els.allowlistBar.classList.remove("hidden");
      els.allowlistBar.innerHTML =
        `<span class="panel-sub">Allowlisted:</span>` +
        allow
          .map(
            (name) =>
              `<button class="allow-chip" data-unallow-name="${esc(name)}" title="Click to remove from allowlist">${esc(name)} &times;</button>`
          )
          .join("");
    } else {
      els.allowlistBar.classList.add("hidden");
      els.allowlistBar.innerHTML = "";
    }

    if (!snap.events || !snap.events.length) {
      els.eventFeed.innerHTML = `<div class="empty-state">No warning or critical write anomalies recorded yet this session.</div>`;
    } else {
      els.eventFeed.innerHTML = snap.events
        .map((ev) => {
          const sevChip = ev.severity === "critical" ? "chip-crit" : "chip-warn";
          return `
            <div class="event-row">
              <div class="event-row-top">
                <span><span class="chip ${sevChip}">${esc(ev.severity.toUpperCase())} (${ev.score})</span> <strong>${esc(ev.name)}</strong> <span class="mono">PID ${ev.pid}</span></span>
                <span class="mono panel-sub">${fmtTime(ev.timestamp)}</span>
              </div>
              <div class="panel-sub">${esc(ev.reasons.join(" · "))} (${fmtRate(ev.write_bps)}, ~${ev.projected_gb_day.toFixed(1)} GB/day)</div>
            </div>
          `;
        })
        .join("");
    }
  }

  function renderTable(snap) {
    const q = state.search.trim().toLowerCase();
    let rows = snap.processes.filter((p) => {
      if (state.hideKernel && p.is_system_kernel) return false;
      if (state.ssdEatersOnly && !p.is_ssd_eater) return false;
      if (state.onlyActive) {
        const active =
          p.is_ssd_eater ||
          p.severity !== "normal" ||
          p.write_bps > 0 ||
          p.read_bps > 0 ||
          p.avg_write_bps_1m >= 1024 ||
          p.session_write_bytes >= 1024 * 1024;
        if (!active) return false;
      }
      if (q) {
        const hay = `${p.name} ${p.pid} ${p.exe_path} ${(p.target_drives || []).join(" ")} ${(p.active_files || []).join(" ")}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const key = state.sortKey;
    const mul = state.sortDir === "asc" ? 1 : -1;
    rows.sort((a, b) => {
      const va = a[key];
      const vb = b[key];
      if (typeof va === "string") return va.localeCompare(vb) * mul;
      return ((va || 0) - (vb || 0)) * mul;
    });

    if (!rows.length) {
      els.procTableBody.innerHTML = `<tr><td colspan="11"><div class="empty-state">No matching processes right now.</div></td></tr>`;
      return;
    }

    els.procTableBody.innerHTML = rows
      .slice(0, 150)
      .map((p) => {
        const sevClass = p.is_ssd_eater
          ? "sev-eater"
          : p.severity === "critical"
          ? "sev-critical"
          : p.severity === "warning"
          ? "sev-warning"
          : "";
        const scoreChip =
          p.severity === "critical"
            ? "chip-crit"
            : p.severity === "warning"
            ? "chip-warn"
            : p.severity === "watch"
            ? "chip-info"
            : "chip-muted";
        const badges = [];
        if (p.is_ssd_eater) badges.push(`<span class="chip chip-ssd">SSD EATER</span>`);
        if (p.tags && p.tags.includes("PIPE_OR_CACHED")) badges.push(`<span class="chip chip-muted">PIPE/RAM</span>`);
        if (p.is_self) badges.push(`<span class="chip chip-ok">SELF</span>`);
        else if (p.is_system_kernel) badges.push(`<span class="chip chip-muted">KERNEL</span>`);
        else if (p.allowlisted) badges.push(`<span class="chip chip-info">MUTED</span>`);
        if (p.target_drives && p.target_drives.length) {
          badges.push(`<span class="chip chip-info mono">${esc(p.target_drives.join(","))}</span>`);
        }

        const subline =
          p.active_files && p.active_files.length
            ? p.active_files[0]
            : p.exe_path || "";

        const share = p.ssd_share_pct || 0;
        const shareCell =
          share >= 1
            ? `<div class="share-cell"><span class="mono">${share.toFixed(0)}%</span><div class="share-bar"><div style="width:${Math.min(100, share)}%"></div></div></div>`
            : `<span class="mono" style="color:var(--text-dim)">0%</span>`;

        return `
          <tr class="${sevClass}" data-row-pid="${p.pid}" data-row-name="${esc(p.name)}">
            <td>
              <div class="proc-name-cell">
                <div class="proc-name-row"><span>${esc(p.name)}</span><span class="mono chip chip-muted">${p.pid}</span>${badges.join("")}</div>
                <span class="proc-path">${esc(subline)}</span>
              </div>
            </td>
            <td class="num"><span class="chip ${scoreChip}">${p.score}</span></td>
            <td class="num">${shareCell}</td>
            <td class="num">${fmtRate(p.write_bps)}</td>
            <td class="num">${fmtRate(p.avg_write_bps_1m)}</td>
            <td class="num">${p.projected_gb_day.toFixed(1)}</td>
            <td class="num">${p.write_ops_sec.toFixed(1)}</td>
            <td class="num">${Math.round(p.write_duty_cycle * 100)}%</td>
            <td class="num">${fmtBytes(p.session_write_bytes)}</td>
            <td class="num">${fmtBytes(p.idle_write_bytes)}</td>
            <td class="actions-col">
              <button class="btn btn-sm btn-ghost" data-inspect-pid="${p.pid}" data-inspect-name="${esc(p.name)}">Inspect</button>
              ${
                p.is_self || p.is_system_kernel
                  ? ""
                  : `<button class="btn btn-sm btn-ghost" data-allow-name="${esc(p.name)}">${p.allowlisted ? "Unmute" : "Mute"}</button>`
              }
            </td>
          </tr>
        `;
      })
      .join("");
  }

  function renderChart(timeline) {
    state.chartPoints = timeline || [];
    const canvas = els.chartCanvas;
    const rect = canvas.parentElement.getBoundingClientRect();
    const dpr = window.devicePixelRatio || 1;
    const w = Math.max(300, Math.floor(rect.width));
    const h = Math.max(150, Math.floor(rect.height));
    if (canvas.width !== w * dpr || canvas.height !== h * dpr) {
      canvas.width = w * dpr;
      canvas.height = h * dpr;
    }

    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);

    const padL = 62;
    const padR = 14;
    const padT = 12;
    const padB = 22;
    const cw = w - padL - padR;
    const ch = h - padT - padB;

    const pts = state.chartPoints;
    const maxVal = Math.max(
      64 * 1024,
      ...pts.map((p) => Math.max(p.write_bps || 0, p.read_bps || 0))
    );

    ctx.strokeStyle = "rgba(36, 50, 74, 0.7)";
    ctx.lineWidth = 1;
    ctx.fillStyle = "#8b9bb4";
    ctx.font = "11px ui-monospace, monospace";
    for (let i = 0; i <= 4; i++) {
      const y = padT + (ch * i) / 4;
      ctx.beginPath();
      ctx.moveTo(padL, y);
      ctx.lineTo(w - padR, y);
      ctx.stroke();
      const val = maxVal * (1 - i / 4);
      ctx.fillText(fmtRate(val), 4, y + 4);
    }

    if (pts.length < 2) return;

    const xFor = (idx) => padL + (idx / Math.max(1, pts.length - 1)) * cw;
    const yFor = (val) => padT + ch - (Math.min(val, maxVal) / maxVal) * ch;

    ctx.fillStyle = "rgba(245, 158, 11, 0.12)";
    const stepW = cw / Math.max(1, pts.length - 1);
    for (let i = 0; i < pts.length; i++) {
      if (pts[i].idle) {
        ctx.fillRect(xFor(i) - stepW * 0.5, padT, stepW + 1, ch);
      }
    }

    ctx.strokeStyle = "#38bdf8";
    ctx.lineWidth = 1.6;
    ctx.beginPath();
    pts.forEach((p, i) => {
      const x = xFor(i);
      const y = yFor(p.read_bps || 0);
      if (i === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.stroke();

    ctx.beginPath();
    pts.forEach((p, i) => {
      const x = xFor(i);
      const y = yFor(p.write_bps || 0);
      if (i === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.strokeStyle = "#ff5d6c";
    ctx.lineWidth = 2.2;
    ctx.stroke();

    ctx.lineTo(xFor(pts.length - 1), padT + ch);
    ctx.lineTo(xFor(0), padT + ch);
    ctx.closePath();
    ctx.fillStyle = "rgba(255, 93, 108, 0.14)";
    ctx.fill();
  }

  function renderAll(snap) {
    state.snap = snap;
    renderHeaderAndKpis(snap);
    renderDrives(snap.drives);
    renderChart(snap.timeline);
    renderSuspects(snap);
    renderTable(snap);
  }

  document.addEventListener("click", (e) => {
    const inspectBtn = e.target.closest("[data-inspect-pid]");
    if (inspectBtn) {
      e.stopPropagation();
      inspectProcess(Number(inspectBtn.dataset.inspectPid), inspectBtn.dataset.inspectName);
      return;
    }
    const allowBtn = e.target.closest("[data-allow-name]");
    if (allowBtn) {
      e.stopPropagation();
      toggleAllowlist(allowBtn.dataset.allowName, null);
      return;
    }
    const unallowBtn = e.target.closest("[data-unallow-name]");
    if (unallowBtn) {
      toggleAllowlist(unallowBtn.dataset.unallowName, false);
      return;
    }
    const row = e.target.closest("tr[data-row-pid]");
    if (row) {
      inspectProcess(Number(row.dataset.rowPid), row.dataset.rowName);
    }
  });

  document.querySelectorAll("#procTable th[data-sort]").forEach((th) => {
    th.addEventListener("click", () => {
      const key = th.dataset.sort;
      if (state.sortKey === key) {
        state.sortDir = state.sortDir === "desc" ? "asc" : "desc";
      } else {
        state.sortKey = key;
        state.sortDir = key === "name" ? "asc" : "desc";
      }
      document.querySelectorAll("#procTable th").forEach((h) => h.classList.remove("sorted-asc", "sorted-desc"));
      th.classList.add(state.sortDir === "asc" ? "sorted-asc" : "sorted-desc");
      if (state.snap) renderTable(state.snap);
    });
  });

  els.searchInput.addEventListener("input", () => {
    state.search = els.searchInput.value;
    if (state.snap) renderTable(state.snap);
  });

  els.ssdEatersOnlyCheck.addEventListener("change", () => {
    state.ssdEatersOnly = els.ssdEatersOnlyCheck.checked;
    if (state.snap) renderTable(state.snap);
  });

  els.onlyActiveCheck.addEventListener("change", () => {
    state.onlyActive = els.onlyActiveCheck.checked;
    if (state.snap) renderTable(state.snap);
  });

  els.hideKernelCheck.addEventListener("change", () => {
    state.hideKernel = els.hideKernelCheck.checked;
    if (state.snap) renderTable(state.snap);
  });

  els.idleSelect.addEventListener("change", () => {
    postJson("/api/settings", { idle_threshold_s: Number(els.idleSelect.value) });
  });

  els.intervalSelect.addEventListener("change", () => {
    postJson("/api/settings", { sample_interval_s: Number(els.intervalSelect.value) });
  });

  els.forceIdleBtn.addEventListener("click", () => {
    const next = !(state.snap && state.snap.settings.force_idle_mode);
    postJson("/api/settings", { force_idle_mode: next });
  });

  els.elevateBtn.addEventListener("click", triggerElevation);

  els.quitBtn.addEventListener("click", async () => {
    try {
      await postJson("/api/shutdown", {});
      els.connStatus.textContent = "Stopped";
      els.connStatus.classList.add("offline");
      showToast("Drive Sentinel stopped. You can close this window.");
      setTimeout(() => window.close(), 350);
    } catch (_e) {
      window.close();
    }
  });

  els.closeModalBtn.addEventListener("click", () => els.inspectModal.classList.add("hidden"));
  els.inspectModal.addEventListener("click", (e) => {
    if (e.target === els.inspectModal) els.inspectModal.classList.add("hidden");
  });

  els.chartCanvas.addEventListener("mousemove", (e) => {
    const pts = state.chartPoints;
    if (pts.length < 2) return;
    const rect = els.chartCanvas.getBoundingClientRect();
    const padL = 62;
    const padR = 14;
    const cw = Math.max(1, rect.width - padL - padR);
    const relX = Math.max(0, Math.min(cw, e.clientX - rect.left - padL));
    const idx = Math.round((relX / cw) * (pts.length - 1));
    const p = pts[idx];
    if (!p) return;
    els.chartTooltip.innerHTML = `${fmtTime(p.t)} · W: ${fmtRate(p.write_bps)} · R: ${fmtRate(p.read_bps)}${p.idle ? " · IDLE" : ""}`;
    els.chartTooltip.style.left = `${Math.min(rect.width - 230, Math.max(8, e.clientX - rect.left + 12))}px`;
    els.chartTooltip.style.top = `10px`;
    els.chartTooltip.classList.remove("hidden");
  });
  els.chartCanvas.addEventListener("mouseleave", () => els.chartTooltip.classList.add("hidden"));
  window.addEventListener("resize", () => {
    if (state.snap) renderChart(state.snap.timeline);
  });

  function connectSSE() {
    const es = new EventSource("/api/events");
    es.onopen = () => {
      els.connStatus.textContent = "Live";
      els.connStatus.classList.remove("offline");
    };
    es.onmessage = (msg) => {
      try {
        const snap = JSON.parse(msg.data);
        renderAll(snap);
      } catch (_err) {
        // Ignore malformed frame
      }
    };
    es.onerror = () => {
      if (state.elevatingOut) {
        window.close();
        return;
      }
      els.connStatus.textContent = "Reconnecting...";
      els.connStatus.classList.add("offline");
    };
  }

  connectSSE();
})();
