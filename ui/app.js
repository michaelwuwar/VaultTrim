(function () {
  "use strict";

  const I18N = {
    zh: {
      title: "VaultTrim · 空间洞察",
      subtitle: "只读 NAS 空间热点分析与三阶段 SHA-256 精确查重",
      loadDemo: "载入示例数据",
      selectRoot: "已授权共享目录",
      minSize: "查重最小体积 (KiB)",
      staleDays: "陈旧大文件阈值 (天)",
      scanNow: "开始只读扫描",
      exportCsv: "导出查重清单 CSV",
      exportJson: "导出 JSON",
      kpiTotal: "已扫描总容量",
      kpiReclaim: "重复可回收空间",
      kpiGroups: "精确重复文件组",
      kpiStale: "陈旧大文件",
      topFolders: "目录占用排行",
      extDist: "文件类型分布",
      dupGroups: "精确重复文件组（全程只读，绝不自动删除）",
      largeFiles: "体积最大 & 陈旧文件清单",
      colPath: "相对路径",
      colExt: "类型",
      colSize: "大小",
      colMod: "修改日期",
      colAge: "距今天数",
      noRoots: "未配置 NAS 授权目录（请管理员编辑 roots.json，或点击右上角「载入示例数据」预览）",
      demoBanner: "当前显示内置合成示例报告（未读取任何真实 NAS 文件）。配置管理员 roots.json 后即可扫描真实共享目录。",
      scanning: "正在执行三阶段只读扫描与 SHA-256 核验...",
      noDups: "未发现满足条件的精确重复文件。",
    },
    en: {
      title: "VaultTrim",
      subtitle: "Read-Only NAS Storage Hotspots & 3-Stage SHA-256 Duplicate Auditor",
      loadDemo: "Load Sample Report",
      selectRoot: "Authorized Shared Folder",
      minSize: "Min Duplicate Size (KiB)",
      staleDays: "Stale File Age (Days)",
      scanNow: "Run Read-Only Scan",
      exportCsv: "Export Duplicates CSV",
      exportJson: "Export JSON",
      kpiTotal: "Scanned Volume",
      kpiReclaim: "Reclaimable Duplicate Space",
      kpiGroups: "Exact Duplicate Groups",
      kpiStale: "Stale Large Files",
      topFolders: "Top Storage Folders",
      extDist: "Storage by Extension",
      dupGroups: "Exact Duplicate Groups (Strictly Read-Only — Never Auto-Deletes)",
      largeFiles: "Largest & Stale Files",
      colPath: "Relative Path",
      colExt: "Type",
      colSize: "Size",
      colMod: "Modified",
      colAge: "Age (Days)",
      noRoots: "No authorized NAS folders configured yet (edit roots.json or click Load Sample Report).",
      demoBanner: "Showing built-in synthetic sample report (no real NAS files were accessed). Configure roots.json to scan authorized shares.",
      scanning: "Running 3-stage read-only scan and SHA-256 verification...",
      noDups: "No exact duplicate files matched the current threshold.",
    },
  };

  const SAMPLE_REPORT = {
    root_id: "sample",
    root_label: "Synthetic Sample NAS Share",
    scanned_at: "2026-12-28T04:00:00Z",
    duration_ms: 412,
    complete: true,
    warnings: [],
    total_files: 1248,
    total_dirs: 86,
    total_bytes: 18454937600,
    duplicate_files: 5,
    reclaimable_bytes: 4917821440,
    duplicate_groups: [
      {
        sha256: "9d4f7c12a8b103e4f9c28176a52f11d8a3c4b9e0123456789abcdef012345678",
        size: 2147483648,
        count: 2,
        reclaimable_bytes: 2147483648,
        files: [
          { rel_path: "Archives/2025-trip-raw.tar", size: 2147483648, mod_time: "2025-07-14" },
          { rel_path: "Incoming/Copy_2025-trip-raw.tar", size: 2147483648, mod_time: "2025-07-18" },
        ],
      },
      {
        sha256: "3c1b8e9145a7d02e9f81034c721a4b6d8877665544332211ffeeddccbbaa9988",
        size: 1385168896,
        count: 3,
        reclaimable_bytes: 2770337792,
        files: [
          { rel_path: "Media/4K/demo-reel-master.mp4", size: 1385168896, mod_time: "2025-03-02" },
          { rel_path: "Backups/Laptop/demo-reel-master.mp4", size: 1385168896, mod_time: "2025-03-05" },
          { rel_path: "Downloads/demo-reel-master (1).mp4", size: 1385168896, mod_time: "2025-03-09" },
        ],
      },
    ],
    top_folders: [
      { rel_path: "Media/4K", file_count: 142, total_size: 8589934592 },
      { rel_path: "Backups/Laptop", file_count: 518, total_size: 4831838208 },
      { rel_path: "Archives", file_count: 64, total_size: 3221225472 },
      { rel_path: "Incoming", file_count: 124, total_size: 1811939328 },
    ],
    extensions: [
      { ext: ".mp4", file_count: 96, total_size: 9663676416 },
      { ext: ".tar", file_count: 12, total_size: 4617089843 },
      { ext: ".jpg", file_count: 820, total_size: 2469606195 },
      { ext: ".iso", file_count: 4, total_size: 1704565146 },
    ],
    largest_files: [
      { rel_path: "Archives/2025-trip-raw.tar", ext: ".tar", size: 2147483648, mod_time: "2025-07-14", age_days: 532 },
      { rel_path: "Media/4K/demo-reel-master.mp4", ext: ".mp4", size: 1385168896, mod_time: "2025-03-02", age_days: 666 },
      { rel_path: "Backups/Laptop/os-image.iso", ext: ".iso", size: 1073741824, mod_time: "2024-11-11", age_days: 777 },
    ],
    stale_large_files: [
      { rel_path: "Archives/2025-trip-raw.tar", ext: ".tar", size: 2147483648, mod_time: "2025-07-14", age_days: 532 },
      { rel_path: "Media/4K/demo-reel-master.mp4", ext: ".mp4", size: 1385168896, mod_time: "2025-03-02", age_days: 666 },
      { rel_path: "Backups/Laptop/os-image.iso", ext: ".iso", size: 1073741824, mod_time: "2024-11-11", age_days: 777 },
    ],
  };

  let lang = (navigator.language || "").toLowerCase().startsWith("zh") ? "zh" : "en";
  let currentReport = null;
  let isLiveMode = false;

  function fmtBytes(b) {
    const n = Number(b || 0);
    if (n < 1024) return n + " B";
    const units = ["KiB", "MiB", "GiB", "TiB"];
    let v = n / 1024, i = 0;
    while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
    return v.toFixed(v >= 100 ? 1 : 2) + " " + units[i];
  }

  function applyLang() {
    const dict = I18N[lang];
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const k = el.getAttribute("data-i18n");
      if (dict[k]) el.textContent = dict[k];
    });
    if (currentReport) renderReport(currentReport);
  }

  function showBanner(msg) {
    const b = document.getElementById("banner");
    if (!msg) { b.hidden = true; return; }
    b.hidden = false;
    b.textContent = msg;
  }

  function renderBars(containerId, items, labelKey) {
    const el = document.getElementById(containerId);
    if (!items || !items.length) { el.innerHTML = "<div class='mute'>-</div>"; return; }
    const max = Math.max(...items.map((x) => x.total_size), 1);
    el.innerHTML = items.map((x) => {
      const pct = Math.max(3, Math.round((x.total_size / max) * 100));
      return `<div class="bar-row">
        <div class="bar-meta"><span>${x[labelKey]}</span><span>${fmtBytes(x.total_size)} (${x.file_count})</span></div>
        <div class="bar-track"><div class="bar-fill" style="width:${pct}%"></div></div>
      </div>`;
    }).join("");
  }

  function renderReport(rep) {
    currentReport = rep;
    document.getElementById("k-total").textContent = fmtBytes(rep.total_bytes);
    document.getElementById("k-files").textContent = `${rep.total_files} files · ${rep.total_dirs} dirs`;
    document.getElementById("k-reclaim").textContent = fmtBytes(rep.reclaimable_bytes);
    document.getElementById("k-dups").textContent = `${rep.duplicate_files} extra copies`;
    document.getElementById("k-groups").textContent = String((rep.duplicate_groups || []).length);
    document.getElementById("k-stale").textContent = String((rep.stale_large_files || []).length);
    document.getElementById("k-mode").textContent = rep.complete ? `Complete · ${rep.duration_ms} ms` : "Partial (see warning)";

    renderBars("folders-list", rep.top_folders, "rel_path");
    renderBars("ext-list", rep.extensions, "ext");

    const dupEl = document.getElementById("dup-list");
    const groups = rep.duplicate_groups || [];
    document.getElementById("dup-meta").textContent = `${groups.length} groups · ${fmtBytes(rep.reclaimable_bytes)}`;
    if (!groups.length) {
      dupEl.innerHTML = `<div class="mute">${I18N[lang].noDups}</div>`;
    } else {
      dupEl.innerHTML = groups.map((g) => `
        <div class="dup-group">
          <div class="dup-head">
            <strong>SHA-256: ${g.sha256.slice(0, 16)}… · ${g.count} copies × ${fmtBytes(g.size)}</strong>
            <span style="color:#0f766e;font-weight:700">Reclaimable: ${fmtBytes(g.reclaimable_bytes)}</span>
          </div>
          <ul class="dup-files">${g.files.map((f) => `<li>${f.rel_path} (${f.mod_time})</li>`).join("")}</ul>
        </div>`).join("");
    }

    const tbody = document.getElementById("large-tbody");
    tbody.innerHTML = (rep.largest_files || []).map((f) => `
      <tr>
        <td>${f.rel_path}</td>
        <td>${f.ext}</td>
        <td class="num">${fmtBytes(f.size)}</td>
        <td>${f.mod_time}</td>
        <td class="num">${f.age_days}</td>
      </tr>`).join("");

    document.getElementById("csv-btn").disabled = false;
    document.getElementById("json-btn").disabled = false;
    if (rep.warnings && rep.warnings.length) {
      showBanner(rep.warnings.join(" | "));
    }
  }

  async function loadRoots() {
    const sel = document.getElementById("root-select");
    try {
      const res = await fetch("api/roots", { cache: "no-store" });
      if (!res.ok) throw new Error("offline");
      const data = await res.json();
      const roots = data.roots || [];
      isLiveMode = roots.length > 0;
      if (!roots.length) {
        sel.innerHTML = `<option value="">--</option>`;
        showBanner(I18N[lang].noRoots);
        renderReport(SAMPLE_REPORT);
      } else {
        sel.innerHTML = roots.map((r) => `<option value="${r.id}">${r.label} (${r.id})</option>`).join("");
      }
    } catch (_) {
      isLiveMode = false;
      sel.innerHTML = `<option value="sample">Synthetic Sample Share</option>`;
      showBanner(I18N[lang].demoBanner);
      renderReport(SAMPLE_REPORT);
    }
  }

  document.getElementById("scan-btn").addEventListener("click", async () => {
    const rootId = document.getElementById("root-select").value;
    if (!isLiveMode || !rootId || rootId === "sample") {
      showBanner(I18N[lang].demoBanner);
      renderReport(SAMPLE_REPORT);
      return;
    }
    showBanner(I18N[lang].scanning);
    const minBytes = Math.max(0, Number(document.getElementById("min-kib").value || 0)) * 1024;
    const staleDays = Math.max(1, Number(document.getElementById("stale-days").value || 180));
    try {
      const res = await fetch("api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-VaultTrim-Request": "1" },
        body: JSON.stringify({ root_id: rootId, min_dup_bytes: minBytes, stale_days: staleDays }),
      });
      const data = await res.json();
      if (!res.ok) { showBanner(data.error || "Scan failed"); return; }
      showBanner("");
      renderReport(data);
    } catch (e) {
      showBanner(String(e));
    }
  });

  document.getElementById("demo-btn").addEventListener("click", () => {
    showBanner(I18N[lang].demoBanner);
    renderReport(SAMPLE_REPORT);
  });

  document.getElementById("lang-btn").addEventListener("click", () => {
    lang = lang === "zh" ? "en" : "zh";
    applyLang();
  });

  document.getElementById("csv-btn").addEventListener("click", () => {
    if (!currentReport) return;
    if (isLiveMode && currentReport.root_id !== "sample") {
      window.location.href = "api/export.csv?root_id=" + encodeURIComponent(currentReport.root_id);
      return;
    }
    const rows = [["group_sha256", "size_bytes", "copies", "reclaimable_bytes", "rel_path", "mod_time"]];
    for (const g of currentReport.duplicate_groups || []) {
      for (const f of g.files) {
        rows.push([g.sha256.slice(0, 16), g.size, g.count, g.reclaimable_bytes, f.rel_path, f.mod_time]);
      }
    }
    const csv = rows.map((r) => r.map((x) => `"${String(x).replace(/"/g, '""')}"`).join(",")).join("\n");
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([csv], { type: "text/csv;charset=utf-8" }));
    a.download = "vaulttrim-duplicates.csv";
    a.click();
  });

  document.getElementById("json-btn").addEventListener("click", () => {
    if (!currentReport) return;
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([JSON.stringify(currentReport, null, 2)], { type: "application/json" }));
    a.download = "vaulttrim-report.json";
    a.click();
  });

  applyLang();
  loadRoots();
})();
