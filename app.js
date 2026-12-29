(() => {
  const raw = window.EVN_DATA;
  const boundaries = window.EVN_BOUNDARIES || null;
  if (!raw) {
    alert("Không tìm thấy dữ liệu vận hành (data.js).");
    return;
  }

  const initialStations = JSON.parse(JSON.stringify(raw.stations));
  let stations = JSON.parse(JSON.stringify(raw.stations));
  const encryptedCustomers = raw.customers || [];
  const customerIndex = new Map(encryptedCustomers.map((c) => [c.h, c]));
  const customerPoints = raw.customer_points || [];

  // Pure-JS SHA-256 (works on HTTPS, localhost, and file:// without WebCrypto restrictions)
  const SHA256_K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ]);

  function sha256Bytes(bytes) {
    const bitLen = bytes.length * 8;
    const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
    const msg = new Uint8Array(paddedLen);
    msg.set(bytes);
    msg[bytes.length] = 0x80;
    const dv = new DataView(msg.buffer);
    dv.setUint32(paddedLen - 4, bitLen >>> 0, false);
    dv.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);

    let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
    let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
    const w = new Uint32Array(64);

    for (let i = 0; i < paddedLen; i += 64) {
      for (let t = 0; t < 16; t++) w[t] = dv.getUint32(i + t * 4, false);
      for (let t = 16; t < 64; t++) {
        const s0 = ((w[t - 15] >>> 7) | (w[t - 15] << 25)) ^ ((w[t - 15] >>> 18) | (w[t - 15] << 14)) ^ (w[t - 15] >>> 3);
        const s1 = ((w[t - 2] >>> 17) | (w[t - 2] << 15)) ^ ((w[t - 2] >>> 19) | (w[t - 2] << 13)) ^ (w[t - 2] >>> 10);
        w[t] = (w[t - 16] + s0 + w[t - 7] + s1) >>> 0;
      }
      let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
      for (let t = 0; t < 64; t++) {
        const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        const ch = (e & f) ^ (~e & g);
        const t1 = (h + S1 + ch + SHA256_K[t] + w[t]) >>> 0;
        const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + t1) >>> 0;
        d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
    }

    const out = new Uint8Array(32);
    const odv = new DataView(out.buffer);
    [h0, h1, h2, h3, h4, h5, h6, h7].forEach((val, idx) => odv.setUint32(idx * 4, val, false));
    return out;
  }

  const utf8Enc = new TextEncoder();
  const utf8Dec = new TextDecoder();

  function sha256Hex(str) {
    return Array.from(sha256Bytes(utf8Enc.encode(str)))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
  }

  function decryptCustomerPayload(upperCode, b64) {
    const bin = atob(b64);
    const cipher = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) cipher[i] = bin.charCodeAt(i);
    const plain = new Uint8Array(cipher.length);
    let offset = 0;
    let counter = 0;
    while (offset < cipher.length) {
      const block = sha256Bytes(utf8Enc.encode(`EVNCPC_KEY|${upperCode}|${counter}`));
      const len = Math.min(block.length, cipher.length - offset);
      for (let i = 0; i < len; i++) plain[offset + i] = cipher[offset + i] ^ block[i];
      offset += len;
      counter++;
    }
    return JSON.parse(utf8Dec.decode(plain));
  }

  function lookupCustomerByExactCode(rawCode) {
    const upper = (rawCode || "").trim().toUpperCase();
    if (!upper) return null;
    const h = sha256Hex(`EVNCPC|${upper}`).slice(0, 24);
    const rec = customerIndex.get(h);
    if (!rec) return null;
    try {
      const data = decryptCustomerPayload(upper, rec.p);
      return {
        id: upper,
        name: data.n,
        station_id: rec.s,
        geo_level: data.g || "unverified",
        lat: data.lat,
        lon: data.lon,
        distance_m: data.d || 0,
      };
    } catch (_) {
      return null;
    }
  }

  const ICONS = {
    outage: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><path d="M13 2L3 14h9l-1 8 10-12h-9l1-8z"/><line x1="2" y1="2" x2="22" y2="22"/></svg>`,
    scheduled: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><polyline points="12 7 12 12 15.5 14"/></svg>`,
    normal: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><path d="M13 2L3 14h9l-1 8 10-12h-9l1-8z"/></svg>`,
    users: `<svg class="icon-svg-sm" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M17 21v-2a4 4 0 00-4-4H5a4 4 0 00-4 4v2"/><circle cx="9" cy="7" r="4"/></svg>`,
    clock: `<svg class="icon-svg-sm" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><polyline points="12 7 12 12 15 14"/></svg>`,
  };

  const state = {
    drillLevel: "unit", // "unit" -> "ward" -> "station"
    unitFilter: "all",
    activeTab: "stations",
    statusFilter: "all",
    scheduleTypeFilter: "all",
    wardFilter: "all",
    searchQuery: "",
    selectedStationId: null,
    hoveredStationId: null,
    matchedCustomer: null,
    matchedCustomersList: [],
    drawerCustQuery: "",
    showHeatmap: true,
    showCustomers: true,
    showLabels: true,
    demoMode: false,
    basemap: "positron",
  };

  const els = {
    updatedAtText: document.getElementById("updatedAtText"),
    headerHotline: document.getElementById("headerHotline"),
    unitSelect: document.getElementById("unitSelect"),
    unitDefaultOpt: document.getElementById("unitDefaultOpt"),
    wardSelect: document.getElementById("wardSelect"),
    searchInput: document.getElementById("searchInput"),
    clearSearchBtn: document.getElementById("clearSearchBtn"),
    customerCard: document.getElementById("customerCard"),
    tabHierarchyLabel: document.getElementById("tabHierarchyLabel"),
    tabStationsCount: document.getElementById("tabStationsCount"),
    tabSchedulesCount: document.getElementById("tabSchedulesCount"),
    hierarchyNav: document.getElementById("hierarchyNav"),
    stationList: document.getElementById("stationList"),
    scheduleList: document.getElementById("scheduleList"),
    panelStations: document.getElementById("panelStations"),
    panelSchedules: document.getElementById("panelSchedules"),
    fitAllBtn: document.getElementById("fitAllBtn"),
    toggleHeatmapBtn: document.getElementById("toggleHeatmapBtn"),
    toggleCustomersBtn: document.getElementById("toggleCustomersBtn"),
    toggleLabelsBtn: document.getElementById("toggleLabelsBtn"),
    locateMeBtn: document.getElementById("locateMeBtn"),
    mapToast: document.getElementById("mapToast"),
    detailDrawer: document.getElementById("detailDrawer"),
    reportOutageBtn: document.getElementById("reportOutageBtn"),
    reportModal: document.getElementById("reportModal"),
    closeReportBtn: document.getElementById("closeReportBtn"),
    reportCustInput: document.getElementById("reportCustInput"),
    checkCustStatusBtn: document.getElementById("checkCustStatusBtn"),
    reportCheckResult: document.getElementById("reportCheckResult"),
  };

  const UNIT_NAME = raw.meta.region.includes("Đà Nẵng") ? "PC Đà Nẵng" : raw.meta.region;
  els.updatedAtText.textContent = `Đồng bộ: ${raw.meta.updated_at}`;
  els.headerHotline.textContent = raw.meta.hotline || "1900 1909";
  els.unitDefaultOpt.textContent = UNIT_NAME;

  function formatDateTime(d) {
    const pad = (n) => String(n).padStart(2, "0");
    return `${pad(d.getDate())}/${pad(d.getMonth() + 1)}/${d.getFullYear()} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
  }

  function norm(str) {
    return (str || "")
      .toLowerCase()
      .normalize("NFD")
      .replace(/[\u0300-\u036f]/g, "")
      .replace(/đ/g, "d")
      .trim();
  }

  function statusMeta(status) {
    if (status === "outage") {
      return {
        label: "Đang mất điện",
        short: "Sự cố",
        pillClass: "pill-outage",
        bannerClass: "banner-outage",
        color: "#dc2626",
        svg: ICONS.outage,
      };
    }
    if (status === "scheduled") {
      return {
        label: "Lịch tạm ngừng",
        short: "Kế hoạch",
        pillClass: "pill-scheduled",
        bannerClass: "banner-scheduled",
        color: "#d97706",
        svg: ICONS.scheduled,
      };
    }
    if (status === "no_data") {
      return {
        label: "Chưa có dữ liệu trạm",
        short: "Chưa có mẫu",
        pillClass: "pill-nodata",
        bannerClass: "banner-normal",
        color: "#94a3b8",
        svg: ICONS.normal,
      };
    }
    return {
      label: "Cấp điện ổn định",
      short: "Ổn định",
      pillClass: "pill-normal",
      bannerClass: "banner-normal",
      color: "#16a34a",
      svg: ICONS.normal,
    };
  }

  function medianVal(arr) {
    if (!arr.length) return 0;
    const s = [...arr].sort((a, b) => a - b);
    const mid = Math.floor(s.length / 2);
    return s.length % 2 !== 0 ? s[mid] : (s[mid - 1] + s[mid]) / 2;
  }

  function aggregateStatus(stationGroup) {
    if (!stationGroup.length) return "no_data";
    if (stationGroup.some((s) => s.status === "outage")) return "outage";
    if (stationGroup.some((s) => s.status === "scheduled")) return "scheduled";
    return "normal";
  }

  function getWardBoundaryFeature(wardName) {
    if (!boundaries || !boundaries.wards || !boundaries.wards.features) return null;
    return boundaries.wards.features.find((f) => f.properties.name === wardName) || null;
  }

  function getWardsSummary() {
    const byWard = new Map();
    stations.forEach((s) => {
      const w = s.ward || "TP. Đà Nẵng";
      if (!byWard.has(w)) byWard.set(w, []);
      byWard.get(w).push(s);
    });

    const allWardNames = new Set(byWard.keys());
    if (boundaries && boundaries.wards && boundaries.wards.features) {
      boundaries.wards.features.forEach((f) => {
        if (f.properties && f.properties.name) allWardNames.add(f.properties.name);
      });
    }

    const summaries = [];
    for (const wardName of allWardNames) {
      const list = byWard.get(wardName) || [];
      const bFeat = getWardBoundaryFeature(wardName);
      const outageCount = list.filter((s) => s.status === "outage").length;
      const scheduledCount = list.filter((s) => s.status === "scheduled").length;
      const normalCount = list.filter((s) => s.status === "normal").length;
      const customerCount = list.reduce((acc, s) => acc + s.customer_count, 0);
      const outageCustomers = list
        .filter((s) => s.status === "outage")
        .reduce((acc, s) => acc + s.customer_count, 0);
      summaries.push({
        name: wardName,
        hasData: list.length > 0,
        stationCount: list.length,
        customerCount,
        outageCustomers,
        outageCount,
        scheduledCount,
        normalCount,
        status: aggregateStatus(list),
        lat: list.length
          ? medianVal(list.map((s) => s.lat))
          : bFeat
          ? bFeat.properties.center_lat
          : 16.052,
        lon: list.length
          ? medianVal(list.map((s) => s.lon))
          : bFeat
          ? bFeat.properties.center_lon
          : 108.218,
        bbox: bFeat ? bFeat.properties.bbox : null,
        stations: list,
      });
    }

    const ord = { outage: 0, scheduled: 1, normal: 2, no_data: 3 };
    summaries.sort(
      (a, b) =>
        ord[a.status] - ord[b.status] ||
        b.customerCount - a.customerCount ||
        a.name.localeCompare(b.name, "vi")
    );
    return summaries;
  }

  function getUnitsSummary() {
    const wards = getWardsSummary();
    const activeWards = wards.filter((w) => w.hasData);
    const outageCount = stations.filter((s) => s.status === "outage").length;
    const scheduledCount = stations.filter((s) => s.status === "scheduled").length;
    const normalCount = stations.filter((s) => s.status === "normal").length;
    const customerCount = stations.reduce((acc, s) => acc + s.customer_count, 0);
    const outageCustomers = stations
      .filter((s) => s.status === "outage")
      .reduce((acc, s) => acc + s.customer_count, 0);
    return [
      {
        id: "pc_danang",
        name: UNIT_NAME,
        wardCount: wards.length,
        activeWardCount: activeWards.length,
        stationCount: stations.length,
        customerCount,
        outageCustomers,
        outageCount,
        scheduledCount,
        normalCount,
        status: aggregateStatus(stations),
        lat: 16.058,
        lon: 108.165,
      },
    ];
  }

  function populateWardSelect() {
    const wards = getWardsSummary();
    els.wardSelect.innerHTML =
      `<option value="all">Tất cả phường/xã (${wards.length})</option>` +
      wards
        .map((w) =>
          w.hasData
            ? `<option value="${w.name}">${w.name} (${w.stationCount} trạm)</option>`
            : `<option value="${w.name}">${w.name}</option>`
        )
        .join("");
  }

  function syncAreaSelects() {
    if (els.unitSelect) {
      els.unitSelect.value = state.drillLevel === "unit" ? "all" : "pc_danang";
    }
    if (els.wardSelect) {
      els.wardSelect.value = state.wardFilter;
    }
  }

  // =========================================================================
  // MapLibre GL JS Vector Map Engine + Dynamic Vector Outage Polygons
  // =========================================================================
  const SATELLITE_STYLE = {
    version: 8,
    sources: {
      "esri-imagery": {
        type: "raster",
        tiles: [
          "https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/tile/{z}/{y}/{x}",
        ],
        tileSize: 256,
        maxzoom: 19,
        attribution: "Tiles &copy; Esri",
      },
      "esri-labels": {
        type: "raster",
        tiles: [
          "https://server.arcgisonline.com/ArcGIS/rest/services/Reference/World_Boundaries_and_Places/MapServer/tile/{z}/{y}/{x}",
        ],
        tileSize: 256,
        maxzoom: 16,
      },
    },
    layers: [
      { id: "esri-imagery-layer", type: "raster", source: "esri-imagery", minzoom: 0, maxzoom: 22 },
      { id: "esri-labels-layer", type: "raster", source: "esri-labels", minzoom: 0, maxzoom: 22 },
    ],
  };

  const BASEMAP_STYLES = {
    positron: "https://tiles.openfreemap.org/styles/positron",
    bright: "https://tiles.openfreemap.org/styles/bright",
    satellite: SATELLITE_STYLE,
  };

  const map = new maplibregl.Map({
    container: "map",
    style: BASEMAP_STYLES.positron,
    center: [108.155, 16.058],
    zoom: 10.65,
    minZoom: 9.8,
    maxZoom: 19,
    maxBounds: [
      [107.68, 15.76],
      [108.58, 16.36],
    ],
    attributionControl: true,
  });

  map.addControl(new maplibregl.NavigationControl({ showCompass: false }), "top-left");

  const customerHoverPopup = new maplibregl.Popup({
    closeButton: false,
    closeOnClick: false,
    className: "cust-hover-popup",
    offset: 10,
  });

  const polygonHoverPopup = new maplibregl.Popup({
    closeButton: false,
    closeOnClick: false,
    className: "zone-hover-popup",
    offset: 12,
  });

  const mapContainerEl = document.getElementById("map");
  let activeMarkers = [];
  let userGpsMarker = null;
  let selectedCustomerMarker = null;
  let toastTimer = null;
  let mapReady = false;
  let isProgrammaticMove = false;
  let progMoveTimer = null;
  let lastManualZoom = 10.65;
  let hoveredWardFeatureId = null;
  let hoveredUnitFeatureId = null;

  function runProgrammaticMove(moveFn) {
    isProgrammaticMove = true;
    if (progMoveTimer) clearTimeout(progMoveTimer);
    const finish = () => {
      isProgrammaticMove = false;
      if (progMoveTimer) {
        clearTimeout(progMoveTimer);
        progMoveTimer = null;
      }
      lastManualZoom = map.getZoom();
      syncSemanticZoomClass();
    };
    progMoveTimer = setTimeout(finish, 950);
    map.once("moveend", finish);
    moveFn();
  }

  function syncSemanticZoomClass() {
    if (!mapContainerEl) return;
    const isFar = map.getZoom() < 14.0;
    mapContainerEl.classList.toggle("map-zoom-far", isFar);
  }

  function handleManualZoomSync() {
    syncSemanticZoomClass();
    if (!mapReady || isProgrammaticMove) return;
    const z = map.getZoom();
    const zoomingIn = z > lastManualZoom + 0.01;
    const zoomingOut = z < lastManualZoom - 0.01;
    let changed = false;

    if (zoomingIn) {
      if (state.drillLevel === "unit" && z >= 13.55) {
        state.drillLevel = "station";
        state.unitFilter = "pc_danang";
        changed = true;
      } else if (state.drillLevel === "unit" && z >= 11.25) {
        state.drillLevel = "ward";
        state.unitFilter = "pc_danang";
        changed = true;
      } else if (state.drillLevel === "ward" && z >= 13.55) {
        state.drillLevel = "station";
        state.unitFilter = "pc_danang";
        changed = true;
      }
    } else if (zoomingOut) {
      if (state.drillLevel === "station" && z < 11.05) {
        state.drillLevel = "unit";
        state.unitFilter = "all";
        state.wardFilter = "all";
        state.selectedStationId = null;
        changed = true;
      } else if (state.drillLevel === "station" && z < 13.05) {
        state.drillLevel = "ward";
        state.unitFilter = "pc_danang";
        state.wardFilter = "all";
        state.selectedStationId = null;
        changed = true;
      } else if (state.drillLevel === "ward" && z < 11.05) {
        state.drillLevel = "unit";
        state.unitFilter = "all";
        state.wardFilter = "all";
        state.selectedStationId = null;
        changed = true;
      }
    }

    lastManualZoom = z;
    if (changed) {
      polygonHoverPopup.remove();
      syncAreaSelects();
      renderAll();
    }
  }

  function showMapToast(msg, durationMs = 4500) {
    if (!els.mapToast) return;
    els.mapToast.innerHTML = msg;
    els.mapToast.classList.remove("hidden");
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => {
      els.mapToast.classList.add("hidden");
    }, durationMs);
  }

  function haversineMeters(lat1, lon1, lat2, lon2) {
    const R = 6371000;
    const toRad = (d) => (d * Math.PI) / 180;
    const dLat = toRad(lat2 - lat1);
    const dLon = toRad(lon2 - lon1);
    const a =
      Math.sin(dLat / 2) ** 2 +
      Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLon / 2) ** 2;
    return 2 * R * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
  }

  function locateUserPosition() {
    if (!navigator.geolocation) {
      showMapToast("Trình duyệt hiện tại không hỗ trợ định vị GPS.");
      return;
    }

    els.locateMeBtn.disabled = true;
    showMapToast("Đang xác định vị trí GPS của bạn...", 3000);

    navigator.geolocation.getCurrentPosition(
      (pos) => {
        els.locateMeBtn.disabled = false;
        const { latitude: lat, longitude: lon, accuracy } = pos.coords;

        // Place or update user GPS blue dot marker
        if (userGpsMarker) userGpsMarker.remove();
        const el = document.createElement("div");
        el.className = "user-gps-wrap";
        el.innerHTML = `<div class="user-gps-halo"></div><div class="user-gps-core"></div>`;
        userGpsMarker = new maplibregl.Marker({ element: el, anchor: "center" })
          .setLngLat([lon, lat])
          .addTo(map);

        // Find nearest substation
        let nearest = null;
        let minDist = Infinity;
        stations.forEach((s) => {
          const d = haversineMeters(lat, lon, s.lat, s.lon);
          if (d < minDist) {
            minDist = d;
            nearest = s;
          }
        });

        const inDaNangBounds = lon >= 107.9 && lon <= 108.42 && lat >= 15.9 && lat <= 16.24;
        if (inDaNangBounds) {
          state.drillLevel = "station";
          state.unitFilter = "pc_danang";
          state.wardFilter = nearest && minDist <= 2500 ? nearest.ward : "all";
          syncAreaSelects();
          renderAll();
        }
        if (inDaNangBounds && nearest) {
          runProgrammaticMove(() => {
            if (minDist < 300) {
              // Very close to substation -> street-level detail zoom
              map.easeTo({
                center: [lon, lat],
                zoom: 16.5,
                padding: getMapPadding(),
                duration: 700,
              });
            } else {
              // Smart framing: enclose both user GPS dot and nearest substation
              const gpsBounds = new maplibregl.LngLatBounds();
              gpsBounds.extend([lon, lat]);
              gpsBounds.extend([nearest.lon, nearest.lat]);
              map.fitBounds(gpsBounds, {
                padding: {
                  top: 90,
                  bottom: 100,
                  left: 90,
                  right: state.selectedStationId && window.innerWidth > 768 ? 460 : 90,
                },
                maxZoom: 16.2,
                duration: 700,
              });
            }
          });
        } else if (inDaNangBounds) {
          runProgrammaticMove(() => {
            map.easeTo({
              center: [lon, lat],
              zoom: 15.8,
              padding: getMapPadding(),
              duration: 700,
            });
          });
        }

        if (nearest) {
          const distLabel =
            minDist >= 1000 ? `${(minDist / 1000).toFixed(1)} km` : `${Math.round(minDist)} m`;
          const meta = statusMeta(nearest.status);
          if (minDist <= 2500) {
            selectStation(nearest.id, false);
          }
          showMapToast(
            `Vị trí của bạn (±${Math.round(accuracy)}m) · Gần nhất: <strong>TBA ${nearest.name}</strong> (${distLabel}) — ${meta.label}`,
            6500
          );
        }
      },
      (err) => {
        els.locateMeBtn.disabled = false;
        if (err.code === 1) {
          showMapToast("Bạn chưa cấp quyền truy cập Vị trí cho trình duyệt.");
        } else if (err.code === 2) {
          showMapToast("Không lấy được tín hiệu GPS từ thiết bị.");
        } else {
          showMapToast("Quá thời gian xác định vị trí GPS. Vui lòng thử lại.");
        }
      },
      { enableHighAccuracy: true, timeout: 10000, maximumAge: 30000 }
    );
  }

  function buildCustomerPointsGeoJSON() {
    const visibleStations = getFilteredStations();
    const visibleMap = new Map(visibleStations.map((s) => [s.id, s]));
    const features = [];

    for (const pt of customerPoints) {
      const st = visibleMap.get(pt.s);
      if (!st) continue;
      features.push({
        type: "Feature",
        properties: {
          station_id: st.id,
          status: st.status,
          name: pt.n || "",
          selected: state.selectedStationId === st.id,
        },
        geometry: {
          type: "Point",
          coordinates: [pt.lon, pt.lat],
        },
      });
    }

    return {
      type: "FeatureCollection",
      features,
    };
  }

  function findWaterLayerId() {
    const style = map.getStyle();
    if (!style || !style.layers) return undefined;
    for (const layer of style.layers) {
      if (layer.type === "fill" && (layer.id === "water" || layer.id.startsWith("water"))) {
        return layer.id;
      }
    }
    return undefined;
  }

  function findFirstSymbolLayerId() {
    const style = map.getStyle();
    if (!style || !style.layers) return undefined;
    // Walk backwards from top of layer stack so our polygons sit ABOVE all fills/buildings/roads
    // and BELOW the top contiguous block of road/place text symbol layers
    let topSymbolId = undefined;
    for (let i = style.layers.length - 1; i >= 0; i--) {
      if (style.layers[i].type === "symbol") {
        topSymbolId = style.layers[i].id;
      } else {
        break;
      }
    }
    return topSymbolId;
  }

  function localizeMapToVietnamese() {
    const style = map.getStyle();
    if (!style || !style.layers) return;
    // Strip name:nonlatin / name_en defaults from OpenFreeMap and force pure Vietnamese labels
    const viTextExpr = ["coalesce", ["get", "name:vi"], ["get", "name"], ["get", "name:latin"]];
    for (const layer of style.layers) {
      if (layer.type !== "symbol") continue;
      if (layer.id.includes("shield") || layer.id.includes("oneway")) continue;
      const tf = layer.layout && layer.layout["text-field"];
      if (!tf) continue;
      try {
        map.setLayoutProperty(layer.id, "text-field", viTextExpr);
      } catch (_) {
        // Ignore non-text symbol layers
      }
    }
  }

  function buildUnitBoundaryGeoJSON() {
    if (!boundaries || !boundaries.unit) return { type: "FeatureCollection", features: [] };
    const u = getUnitsSummary()[0];
    const matchesFilter = state.statusFilter === "all" || u.status === state.statusFilter;
    return {
      type: "FeatureCollection",
      features: boundaries.unit.features.map((f, idx) => ({
        type: "Feature",
        id: idx + 1,
        properties: {
          ...f.properties,
          status: u.status,
          station_count: u.stationCount,
          customer_count: u.customerCount,
          outage_count: u.outageCount,
          scheduled_count: u.scheduledCount,
          outage_customers: u.outageCustomers,
          ward_count: u.wardCount,
          active_ward_count: u.activeWardCount,
          dimmed: !matchesFilter,
        },
        geometry: f.geometry,
      })),
    };
  }

  function buildWardsBoundaryGeoJSON() {
    if (!boundaries || !boundaries.wards) return { type: "FeatureCollection", features: [] };
    const summaryMap = new Map(getWardsSummary().map((w) => [w.name, w]));
    return {
      type: "FeatureCollection",
      features: boundaries.wards.features.map((f, idx) => {
        const name = f.properties.name;
        const w = summaryMap.get(name);
        const status = w ? w.status : "no_data";
        const matchesFilter = state.statusFilter === "all" || status === state.statusFilter;
        const isSelected = state.drillLevel === "station" && state.wardFilter === name;
        const isOtherInStation =
          state.drillLevel === "station" && state.wardFilter !== "all" && state.wardFilter !== name;
        return {
          type: "Feature",
          id: idx + 100,
          properties: {
            ...f.properties,
            status,
            has_data: w ? w.hasData : false,
            station_count: w ? w.stationCount : 0,
            customer_count: w ? w.customerCount : 0,
            outage_count: w ? w.outageCount : 0,
            scheduled_count: w ? w.scheduledCount : 0,
            outage_customers: w ? w.outageCustomers : 0,
            is_selected: isSelected,
            is_dimmed: !matchesFilter || isOtherInStation,
          },
          geometry: f.geometry,
        };
      }),
    };
  }

  function ensureVectorLayers() {
    if (!mapReady) return;
    localizeMapToVietnamese();
    const custGeoJSON = buildCustomerPointsGeoJSON();
    const unitGeoJSON = buildUnitBoundaryGeoJSON();
    const wardsGeoJSON = buildWardsBoundaryGeoJSON();

    if (map.getSource("customer-points")) {
      map.getSource("customer-points").setData(custGeoJSON);
      if (map.getSource("admin-unit")) map.getSource("admin-unit").setData(unitGeoJSON);
      if (map.getSource("admin-wards")) map.getSource("admin-wards").setData(wardsGeoJSON);
      syncAdminBoundaryLayers();
      syncCustomerDotsVisibility();
      syncHeatmapVisibility();
      return;
    }

    const beforeLabelId = findFirstSymbolLayerId();
    const beforeWaterId = findWaterLayerId() || beforeLabelId;

    // 0a. PowerOutage.us-style Level 1: Đơn vị điện lực (placed BELOW water layer so Sông Hàn & Vịnh Đà Nẵng mask water overhangs cleanly!)
    map.addSource("admin-unit", { type: "geojson", data: unitGeoJSON });
    map.addLayer(
      {
        id: "admin-unit-fill",
        type: "fill",
        source: "admin-unit",
        paint: {
          "fill-color": [
            "match",
            ["get", "status"],
            "outage",
            "#ef4444",
            "scheduled",
            "#f59e0b",
            "#22c55e",
          ],
          "fill-opacity": [
            "case",
            ["boolean", ["get", "dimmed"], false],
            0.03,
            ["boolean", ["feature-state", "hover"], false],
            0.22,
            0.13,
          ],
        },
      },
      beforeWaterId
    );
    map.addLayer(
      {
        id: "admin-unit-line",
        type: "line",
        source: "admin-unit",
        paint: {
          "line-color": [
            "match",
            ["get", "status"],
            "outage",
            "#b91c1c",
            "scheduled",
            "#b45309",
            "#15803d",
          ],
          "line-width": ["case", ["boolean", ["feature-state", "hover"], false], 2.2, 1.4],
          "line-opacity": 0.65,
        },
      },
      beforeWaterId
    );

    // 0b. PowerOutage.us-style Level 2 & 3: All 15 Da Nang Wards/Communes (clipped cleanly by water layer!)
    map.addSource("admin-wards", { type: "geojson", data: wardsGeoJSON });
    map.addLayer(
      {
        id: "admin-wards-fill",
        type: "fill",
        source: "admin-wards",
        paint: {
          "fill-color": [
            "match",
            ["get", "status"],
            "outage",
            "#ef4444",
            "scheduled",
            "#f59e0b",
            "normal",
            "#22c55e",
            "#94a3b8",
          ],
          "fill-opacity": [
            "case",
            ["boolean", ["get", "is_selected"], false],
            0.03,
            ["boolean", ["get", "is_dimmed"], false],
            0.02,
            ["boolean", ["feature-state", "hover"], false],
            ["case", ["boolean", ["get", "has_data"], false], 0.28, 0.11],
            ["case", ["boolean", ["get", "has_data"], false], 0.16, 0.045],
          ],
        },
      },
      beforeWaterId
    );
    // Subtle white casing under ward boundaries for clean separation
    map.addLayer(
      {
        id: "admin-wards-casing",
        type: "line",
        source: "admin-wards",
        paint: {
          "line-color": "#ffffff",
          "line-width": ["case", ["boolean", ["get", "is_selected"], false], 3.0, 1.5],
          "line-opacity": 0.65,
        },
      },
      beforeWaterId
    );
    map.addLayer(
      {
        id: "admin-wards-line",
        type: "line",
        source: "admin-wards",
        paint: {
          "line-color": [
            "case",
            ["boolean", ["get", "is_selected"], false],
            "#002992",
            ["boolean", ["feature-state", "hover"], false],
            "#002992",
            [
              "match",
              ["get", "status"],
              "outage",
              "#b91c1c",
              "scheduled",
              "#b45309",
              "normal",
              "#15803d",
              "#94a3b8",
            ],
          ],
          "line-width": [
            "case",
            ["boolean", ["get", "is_selected"], false],
            2.0,
            ["boolean", ["feature-state", "hover"], false],
            1.9,
            ["boolean", ["get", "has_data"], false],
            1.1,
            0.75,
          ],
          "line-opacity": [
            "case",
            ["boolean", ["get", "is_selected"], false],
            0.85,
            ["boolean", ["get", "is_dimmed"], false],
            0.3,
            0.62,
          ],
        },
      },
      beforeWaterId
    );

    // 1. Customer Points GeoJSON Source (powers both Heatmap at far zoom & Dots at close zoom)
    map.addSource("customer-points", {
      type: "geojson",
      data: custGeoJSON,
    });

    // 1a. Monochrome Warm Customer Density Heatmap (visible at far/mid zoom, fades out smoothly >= 14.6)
    map.addLayer(
      {
        id: "customers-heatmap",
        type: "heatmap",
        source: "customer-points",
        maxzoom: 15.5,
        paint: {
          "heatmap-weight": 1,
          "heatmap-intensity": [
            "interpolate",
            ["linear"],
            ["zoom"],
            11.5,
            0.85,
            13.5,
            1.25,
            14.8,
            1.5,
          ],
          "heatmap-color": [
            "interpolate",
            ["linear"],
            ["heatmap-density"],
            0,
            "rgba(255, 255, 255, 0)",
            0.18,
            "rgba(254, 215, 170, 0.42)",
            0.42,
            "rgba(251, 146, 60, 0.62)",
            0.70,
            "rgba(220, 38, 38, 0.78)",
            1.0,
            "rgba(153, 27, 27, 0.90)",
          ],
          "heatmap-radius": [
            "interpolate",
            ["linear"],
            ["zoom"],
            11.5,
            18,
            13.5,
            30,
            15.0,
            38,
          ],
          "heatmap-opacity": [
            "interpolate",
            ["linear"],
            ["zoom"],
            13.8,
            0.84,
            14.6,
            0.35,
            15.2,
            0.0,
          ],
        },
      },
      beforeLabelId
    );

    // 1b. All 152 Customer Dots (Semantic Zoom: hidden at far zoom < 13.8, smooth appear & scale at >= 13.8)

    map.addLayer({
      id: "customers-dots",
      type: "circle",
      source: "customer-points",
      paint: {
        "circle-color": [
          "match",
          ["get", "status"],
          "outage",
          "#c81e1e",
          "scheduled",
          "#b45309",
          "#15803d",
        ],
        "circle-radius": [
          "interpolate",
          ["linear"],
          ["zoom"],
          13.6,
          2.6,
          14.6,
          4.2,
          16.0,
          5.8,
          18.0,
          7.4,
        ],
        "circle-opacity": [
          "interpolate",
          ["linear"],
          ["zoom"],
          13.5,
          0.0,
          13.9,
          0.9,
          14.8,
          0.96,
        ],
        "circle-stroke-color": "#ffffff",
        "circle-stroke-width": [
          "interpolate",
          ["linear"],
          ["zoom"],
          13.8,
          0.9,
          15.5,
          1.6,
        ],
        "circle-stroke-opacity": [
          "interpolate",
          ["linear"],
          ["zoom"],
          13.5,
          0.0,
          13.9,
          0.95,
        ],
      },
    });

    // 2. Dashed Feeder Connection Line (Substation -> Selected Customer)
    map.addSource("customer-link", {
      type: "geojson",
      data: { type: "FeatureCollection", features: [] },
    });
    map.addLayer({
      id: "customer-link-line",
      type: "line",
      source: "customer-link",
      paint: {
        "line-color": "#002992",
        "line-width": 2.4,
        "line-dasharray": [2.5, 2],
        "line-opacity": 0.9,
      },
    });

    syncAdminBoundaryLayers();
    syncHeatmapVisibility();
    syncCustomerDotsVisibility();
    renderCustomerPinAndLink();
  }

  function syncAdminBoundaryLayers() {
    const showUnit = state.drillLevel === "unit";
    const showWards = state.drillLevel === "ward" || state.drillLevel === "station";
    ["admin-unit-fill", "admin-unit-line"].forEach((id) => {
      if (map.getLayer(id)) map.setLayoutProperty(id, "visibility", showUnit ? "visible" : "none");
    });
    ["admin-wards-fill", "admin-wards-casing", "admin-wards-line"].forEach((id) => {
      if (map.getLayer(id)) map.setLayoutProperty(id, "visibility", showWards ? "visible" : "none");
    });

    // At Level 3 (station), keep ward borders crisp but fade fill opacity down so street map & heatmap shine
    if (map.getLayer("admin-wards-fill")) {
      if (state.drillLevel === "station") {
        map.setPaintProperty("admin-wards-fill", "fill-opacity", [
          "case",
          ["boolean", ["get", "is_selected"], false],
          0.03,
          0.015,
        ]);
      } else {
        map.setPaintProperty("admin-wards-fill", "fill-opacity", [
          "case",
          ["boolean", ["get", "is_dimmed"], false],
          0.02,
          ["boolean", ["feature-state", "hover"], false],
          ["case", ["boolean", ["get", "has_data"], false], 0.28, 0.11],
          ["case", ["boolean", ["get", "has_data"], false], 0.16, 0.045],
        ]);
      }
    }
  }

  // Interactive Hover & Click on Level 1 Unit Polygon (PC Đà Nẵng)
  map.on("mousemove", "admin-unit-fill", (e) => {
    if (state.drillLevel !== "unit" || !e.features || !e.features.length) return;
    map.getCanvas().style.cursor = "pointer";
    const feat = e.features[0];
    if (hoveredUnitFeatureId !== null && hoveredUnitFeatureId !== feat.id) {
      map.setFeatureState({ source: "admin-unit", id: hoveredUnitFeatureId }, { hover: false });
    }
    hoveredUnitFeatureId = feat.id;
    map.setFeatureState({ source: "admin-unit", id: hoveredUnitFeatureId }, { hover: true });

    const p = feat.properties;
    const meta = statusMeta(p.status);
    polygonHoverPopup
      .setLngLat(e.lngLat)
      .setHTML(`
        <div class="poly-tip-title">${p.name}</div>
        <div class="poly-tip-status"><i class="poly-tip-dot" style="background:${meta.color}"></i>${meta.label}</div>
        <div class="poly-tip-meta">
          ${p.ward_count} phường/xã · ${p.station_count} trạm mẫu · ${p.customer_count} KH<br/>
          <strong>${p.outage_count}</strong> sự cố (${p.outage_customers} KH) · <strong>${p.scheduled_count}</strong> lịch cắt
        </div>
        <div class="poly-tip-cta">Nhấn để xem ranh giới các phường →</div>
      `)
      .addTo(map);
  });

  map.on("mouseleave", "admin-unit-fill", () => {
    if (hoveredUnitFeatureId !== null && map.getSource("admin-unit")) {
      map.setFeatureState({ source: "admin-unit", id: hoveredUnitFeatureId }, { hover: false });
    }
    hoveredUnitFeatureId = null;
    map.getCanvas().style.cursor = "";
    polygonHoverPopup.remove();
  });

  map.on("click", "admin-unit-fill", () => {
    if (state.drillLevel !== "unit") return;
    polygonHoverPopup.remove();
    drillToUnit("pc_danang", true);
  });

  // Interactive Hover & Click on Level 2 Ward Polygons (All 15 Da Nang Wards)
  map.on("mousemove", "admin-wards-fill", (e) => {
    if (state.drillLevel !== "ward" || !e.features || !e.features.length) {
      if (state.drillLevel !== "unit") polygonHoverPopup.remove();
      return;
    }
    map.getCanvas().style.cursor = "pointer";
    const feat = e.features[0];
    if (hoveredWardFeatureId !== null && hoveredWardFeatureId !== feat.id) {
      map.setFeatureState({ source: "admin-wards", id: hoveredWardFeatureId }, { hover: false });
    }
    hoveredWardFeatureId = feat.id;
    map.setFeatureState({ source: "admin-wards", id: hoveredWardFeatureId }, { hover: true });

    const p = feat.properties;
    const meta = statusMeta(p.status);
    const hasData = p.has_data === true || p.has_data === "true";
    const detailLine = hasData
      ? `${p.station_count} trạm biến áp · ${p.customer_count} khách hàng<br/><strong>${p.outage_count}</strong> sự cố · <strong>${p.scheduled_count}</strong> lịch cắt`
      : `Khu vực thuộc ${UNIT_NAME}<br/>Chưa có trạm mẫu trong dữ liệu minh họa`;
    const ctaLine = hasData
      ? `<div class="poly-tip-cta">Nhấn để xem ${p.station_count} trạm biến áp →</div>`
      : `<div class="poly-tip-cta">Nhấn để phóng to ranh giới khu vực →</div>`;

    polygonHoverPopup
      .setLngLat(e.lngLat)
      .setHTML(`
        <div class="poly-tip-title">${p.name}</div>
        <div class="poly-tip-status"><i class="poly-tip-dot" style="background:${meta.color}"></i>${meta.label}</div>
        <div class="poly-tip-meta">${detailLine}</div>
        ${ctaLine}
      `)
      .addTo(map);
  });

  map.on("mouseleave", "admin-wards-fill", () => {
    if (hoveredWardFeatureId !== null && map.getSource("admin-wards")) {
      map.setFeatureState({ source: "admin-wards", id: hoveredWardFeatureId }, { hover: false });
    }
    hoveredWardFeatureId = null;
    map.getCanvas().style.cursor = "";
    polygonHoverPopup.remove();
  });

  map.on("click", "admin-wards-fill", (e) => {
    if (state.drillLevel !== "ward" || !e.features || !e.features.length) return;
    const wName = e.features[0].properties && e.features[0].properties.name;
    polygonHoverPopup.remove();
    if (wName) drillToWard(wName, true);
  });

  function syncHeatmapVisibility() {
    if (map.getLayer("customers-heatmap")) {
      const vis = state.drillLevel === "station" && state.showHeatmap ? "visible" : "none";
      map.setLayoutProperty("customers-heatmap", "visibility", vis);
    }
  }

  function syncCustomerDotsVisibility() {
    if (map.getLayer("customers-dots")) {
      const vis = state.drillLevel === "station" && state.showCustomers ? "visible" : "none";
      map.setLayoutProperty("customers-dots", "visibility", vis);
    }
  }

  // Interactive Customer Dot Hover (shows ONLY customer name) & Click (opens station detail)
  map.on("mousemove", "customers-dots", (e) => {
    if (state.drillLevel !== "station" || map.getZoom() < 13.7 || !e.features || !e.features.length) {
      customerHoverPopup.remove();
      return;
    }
    map.getCanvas().style.cursor = "pointer";
    const feat = e.features[0];
    const name = feat.properties && feat.properties.name;
    if (!name) return;
    customerHoverPopup
      .setLngLat(feat.geometry.coordinates)
      .setText(name)
      .addTo(map);
  });

  map.on("mouseleave", "customers-dots", () => {
    map.getCanvas().style.cursor = "";
    customerHoverPopup.remove();
  });

  map.on("click", "customers-dots", (e) => {
    if (state.drillLevel !== "station" || map.getZoom() < 13.7 || !e.features || !e.features.length) return;
    const sid = e.features[0].properties && e.features[0].properties.station_id;
    if (sid) {
      selectStation(sid, false);
    }
  });

  map.on("zoom", handleManualZoomSync);

  map.on("load", () => {
    mapReady = true;
    lastManualZoom = map.getZoom();
    ensureVectorLayers();
    renderMarkers();
    syncSemanticZoomClass();
  });

  map.on("styledata", () => {
    if (mapReady && map.isStyleLoaded() && !map.getSource("customer-points")) {
      ensureVectorLayers();
    }
  });

  function setBasemap(key) {
    if (!BASEMAP_STYLES[key] || state.basemap === key) return;
    state.basemap = key;
    document.querySelectorAll(".bm-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.basemap === key);
    });

    map.setStyle(BASEMAP_STYLES[key]);
    map.once("idle", () => {
      if (!map.getSource("customer-points")) {
        ensureVectorLayers();
      }
    });
  }

  function getStationById(id) {
    return stations.find((s) => s.id === id);
  }

  function stationMatchesWard(s) {
    if (state.wardFilter === "all") return true;
    return s.ward === state.wardFilter;
  }

  function getFilteredStations() {
    const q = norm(state.searchQuery);
    return stations.filter((s) => {
      if (!stationMatchesWard(s)) return false;
      if (state.statusFilter !== "all" && s.status !== state.statusFilter) return false;
      if (!q) return true;
      if (state.matchedCustomer) return s.id === state.matchedCustomer.station_id;

      return (
        norm(s.name).includes(q) ||
        norm(s.ward).includes(q) ||
        norm(s.reason).includes(q)
      );
    });
  }

  function getMapPadding() {
    const rightPad = state.selectedStationId && window.innerWidth > 768 ? 436 : 64;
    return { top: 64, bottom: 76, left: 64, right: rightPad };
  }

  function fitVisibleStations(animate = true) {
    const list = getFilteredStations();
    const targets = list.length ? list : stations;
    if (!targets.length) return;

    // If only 1 station visible, frame its nearby customer dots cleanly at ward/station overview
    if (targets.length === 1) {
      runProgrammaticMove(() => {
        map.easeTo({
          center: [targets[0].lon, targets[0].lat],
          zoom: 14.5,
          padding: getMapPadding(),
          duration: animate ? 650 : 0,
        });
      });
      return;
    }

    const bounds = new maplibregl.LngLatBounds();
    targets.forEach((s) => {
      bounds.extend([s.lon, s.lat]);
    });

    runProgrammaticMove(() => {
      map.fitBounds(bounds, {
        padding: getMapPadding(),
        maxZoom: 14.8,
        duration: animate ? 650 : 0,
      });
    });
  }

  function drillToRoot(animate = true) {
    state.drillLevel = "unit";
    state.unitFilter = "all";
    state.wardFilter = "all";
    state.selectedStationId = null;
    state.matchedCustomer = null;
    polygonHoverPopup.remove();
    syncAreaSelects();
    renderAll();
    if (mapReady) {
      runProgrammaticMove(() => {
        map.easeTo({
          center: [108.155, 16.058],
          zoom: 10.65,
          padding: { top: 40, bottom: 40, left: 40, right: 40 },
          duration: animate ? 650 : 0,
        });
      });
    }
  }

  function drillToUnit(unitId = "pc_danang", animate = true) {
    state.drillLevel = "ward";
    state.unitFilter = unitId;
    state.wardFilter = "all";
    state.selectedStationId = null;
    state.matchedCustomer = null;
    polygonHoverPopup.remove();
    syncAreaSelects();
    renderAll();
    if (mapReady) {
      runProgrammaticMove(() => {
        map.easeTo({
          center: [108.185, 16.052],
          zoom: 11.75,
          padding: { top: 48, bottom: 56, left: 48, right: 48 },
          duration: animate ? 650 : 0,
        });
      });
    }
  }

  function drillToWard(wardName, animate = true) {
    state.drillLevel = "station";
    state.unitFilter = "pc_danang";
    state.wardFilter = wardName || "all";
    state.selectedStationId = null;
    state.matchedCustomer = null;
    polygonHoverPopup.remove();
    syncAreaSelects();
    renderAll();
    if (mapReady) {
      const bFeat = wardName && wardName !== "all" ? getWardBoundaryFeature(wardName) : null;
      const wardStations = getFilteredStations();
      if (wardStations.length) {
        fitVisibleStations(animate);
      } else if (bFeat && bFeat.properties && bFeat.properties.bbox) {
        const [minLon, minLat, maxLon, maxLat] = bFeat.properties.bbox;
        runProgrammaticMove(() => {
          map.fitBounds(
            [
              [minLon, minLat],
              [maxLon, maxLat],
            ],
            {
              padding: getMapPadding(),
              maxZoom: 14.4,
              duration: animate ? 650 : 0,
            }
          );
        });
      }
    }
  }

  function flyToStationSmart(s, animate = true) {
    if (!s) return;
    const bounds = new maplibregl.LngLatBounds();
    bounds.extend([s.lon, s.lat]);

    // Include customer points within 450m of this station so smart framing never zooms out due to outliers
    const nearPts = customerPoints.filter(
      (pt) => pt.s === s.id && haversineMeters(s.lat, s.lon, pt.lat, pt.lon) <= 450
    );
    nearPts.forEach((pt) => bounds.extend([pt.lon, pt.lat]));

    runProgrammaticMove(() => {
      if (nearPts.length >= 2) {
        map.fitBounds(bounds, {
          padding: {
            top: 84,
            bottom: 92,
            left: 84,
            right: state.selectedStationId && window.innerWidth > 768 ? 456 : 84,
          },
          maxZoom: 16.4,
          duration: animate ? 650 : 0,
        });
        // Guarantee station click always zooms into detail tier (>= 14.8) so icons & customer dots are crisp
        map.once("moveend", () => {
          if (map.getZoom() < 14.8) {
            runProgrammaticMove(() => {
              map.easeTo({
                center: [s.lon, s.lat],
                zoom: 15.2,
                padding: getMapPadding(),
                duration: 350,
              });
            });
          }
        });
      } else {
        map.easeTo({
          center: [s.lon, s.lat],
          zoom: 15.8,
          padding: getMapPadding(),
          duration: animate ? 650 : 0,
        });
      }
    });
  }

  function renderMarkers() {
    activeMarkers.forEach((m) => m.remove());
    activeMarkers = [];
    customerHoverPopup.remove();

    // Levels 1 & 2 (Unit & Ward): Pure PowerOutage.us choropleth polygons + hover tooltips (no floating badges)
    if (state.drillLevel === "unit" || state.drillLevel === "ward") {
      return;
    }

    // Level 3: Từng Trạm biến áp (Substation Detail)
    if (!state.showLabels) return;

    const visibleStations = getFilteredStations();
    const counts = stations.map((s) => s.customer_count);
    const minC = Math.min(...counts, 1);
    const maxC = Math.max(...counts, 1);

    // Sort so outage & selected markers render on top in DOM stacking order
    const ordered = [...visibleStations].sort((a, b) => {
      const rank = (st) =>
        state.selectedStationId === st.id ? 3 : st.status === "outage" ? 2 : st.status === "scheduled" ? 1 : 0;
      return rank(a) - rank(b);
    });

    ordered.forEach((s) => {
      const meta = statusMeta(s.status);
      const isSelected = state.selectedStationId === s.id;
      const ratio = maxC > minC ? (s.customer_count - minC) / (maxC - minC) : 0.5;
      const farSize = Math.round(28 + ratio * 14); // 28px..42px proportional to customer_count

      // Smart anti-collision for close northern/southern station pairs
      const hasCloseSouthernNeighbor = visibleStations.some(
        (other) =>
          other.id !== s.id &&
          Math.abs(s.lon - other.lon) < 0.0032 &&
          s.lat > other.lat &&
          s.lat - other.lat < 0.0035
      );
      const labelPosClass = hasCloseSouthernNeighbor ? "label-top" : "";
      const labelHtml = state.showLabels
        ? `<div class="marker-label ${labelPosClass}">${s.name}</div>`
        : "";

      const el = document.createElement("div");
      el.className = "station-marker-el";
      el.innerHTML = `
        <div class="station-marker-wrap marker-${s.status} ${isSelected ? "selected" : ""}" style="--far-size:${farSize}px">
          ${s.status === "outage" ? '<div class="marker-pulse"></div>' : ""}
          <div class="station-marker-core" title="TBA ${s.name} · ${s.customer_count} khách hàng">
            ${meta.svg}
          </div>
          ${labelHtml}
        </div>
      `;

      el.addEventListener("click", (ev) => {
        ev.stopPropagation();
        selectStation(s.id, true);
      });

      const marker = new maplibregl.Marker({ element: el, anchor: "center" })
        .setLngLat([s.lon, s.lat])
        .addTo(map);

      activeMarkers.push(marker);
    });
  }

  function renderCustomerPinAndLink() {
    if (selectedCustomerMarker) {
      selectedCustomerMarker.remove();
      selectedCustomerMarker = null;
    }

    const emptyFC = { type: "FeatureCollection", features: [] };
    const c = state.matchedCustomer;
    const hasExactPoint = c && c.lat && c.lon;

    if (!hasExactPoint) {
      if (mapReady && map.getSource("customer-link")) {
        map.getSource("customer-link").setData(emptyFC);
      }
      return;
    }

    const s = getStationById(c.station_id);
    if (!s) return;

    // Draw dashed line from substation to customer point
    if (mapReady && map.getSource("customer-link")) {
      map.getSource("customer-link").setData({
        type: "FeatureCollection",
        features: [
          {
            type: "Feature",
            geometry: {
              type: "LineString",
              coordinates: [
                [s.lon, s.lat],
                [c.lon, c.lat],
              ],
            },
          },
        ],
      });
    }

    // Place customer home pin marker
    const el = document.createElement("div");
    el.className = "cust-pin-wrap";
    el.innerHTML = `
      <div class="cust-pin-dot">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
          <path d="M3 10.5L12 3l9 7.5"/>
          <path d="M5 9.5V20h14V9.5"/>
        </svg>
      </div>
      <div class="cust-pin-label">${c.name}</div>
    `;
    selectedCustomerMarker = new maplibregl.Marker({ element: el, anchor: "top" })
      .setLngLat([c.lon, c.lat])
      .addTo(map);
  }

  function renderMapLayers() {
    ensureVectorLayers();
    renderMarkers();
    renderCustomerPinAndLink();
  }

  // =========================================================================
  // Sidebar & Modal Renderers
  // =========================================================================
  function renderSummaryCounts() {
    const scoped = stations.filter(stationMatchesWard);
    const outageList = scoped.filter((s) => s.status === "outage");
    const schedList = scoped.filter((s) => s.status === "scheduled");

    if (state.drillLevel === "unit") {
      const units = getUnitsSummary().filter(
        (u) => state.statusFilter === "all" || u.status === state.statusFilter
      );
      if (els.tabHierarchyLabel) els.tabHierarchyLabel.textContent = "Đơn vị điện lực";
      els.tabStationsCount.textContent = units.length;
    } else if (state.drillLevel === "ward") {
      const wards = getWardsSummary().filter(
        (w) => state.statusFilter === "all" || w.status === state.statusFilter
      );
      if (els.tabHierarchyLabel) els.tabHierarchyLabel.textContent = "Phường / Khu vực";
      els.tabStationsCount.textContent = wards.length;
    } else {
      if (els.tabHierarchyLabel) els.tabHierarchyLabel.textContent = "Trạm biến áp";
      els.tabStationsCount.textContent = getFilteredStations().length;
    }

    els.tabSchedulesCount.textContent = outageList.length + schedList.length;
  }

  function renderHierarchyNav() {
    if (!els.hierarchyNav) return;
    if (state.drillLevel === "unit") {
      els.hierarchyNav.innerHTML = `
        <div class="crumb-trail">
          <span class="crumb-current">Cấp 1/3: Đơn vị điện lực</span>
        </div>
        <span class="crumb-sep">Chọn đơn vị để xem phường</span>
      `;
      return;
    }

    if (state.drillLevel === "ward") {
      els.hierarchyNav.innerHTML = `
        <div class="crumb-trail">
          <button type="button" class="crumb-btn" data-nav="root">Đơn vị</button>
          <span class="crumb-sep">›</span>
          <span class="crumb-current">${UNIT_NAME}</span>
        </div>
        <button type="button" class="level-back-btn" data-nav="root">← Cấp đơn vị</button>
      `;
    } else {
      const wardLabel = state.wardFilter === "all" ? "Tất cả phường" : state.wardFilter;
      els.hierarchyNav.innerHTML = `
        <div class="crumb-trail">
          <button type="button" class="crumb-btn" data-nav="root">Đơn vị</button>
          <span class="crumb-sep">›</span>
          <button type="button" class="crumb-btn" data-nav="unit">${UNIT_NAME}</button>
          <span class="crumb-sep">›</span>
          <span class="crumb-current">${wardLabel}</span>
        </div>
        <button type="button" class="level-back-btn" data-nav="unit">← Cấp phường</button>
      `;
    }

    els.hierarchyNav.querySelectorAll("[data-nav]").forEach((btn) => {
      btn.addEventListener("click", () => {
        if (btn.dataset.nav === "root") drillToRoot(true);
        else if (btn.dataset.nav === "unit") drillToUnit("pc_danang", true);
      });
    });
  }

  function renderCustomerCard() {
    const c = state.matchedCustomer;

    if (!c) {
      els.customerCard.classList.add("hidden");
      els.customerCard.innerHTML = "";
      return;
    }

    const s = getStationById(c.station_id);
    const meta = statusMeta(s.status);
    const highlightHtml =
      s.status === "outage"
        ? `<strong>Đang mất điện sự cố</strong> · Dự kiến cấp điện lại: <strong>${s.est_restore}</strong><br/>Nguyên nhân: ${s.reason}`
        : s.status === "scheduled"
        ? `<strong>Lịch tạm ngừng cấp điện:</strong> ${s.start_time} – ${s.est_restore}<br/>Lý do: ${s.reason}`
        : `Trạm biến áp <strong>${s.name}</strong> đang cấp điện ổn định, chưa ghi nhận lịch tạm ngừng cấp điện.`;

    els.customerCard.className = `customer-result status-${s.status}`;
    els.customerCard.innerHTML = `
      <div class="cust-head">
        <div>
          <div class="cust-title">${c.name}</div>
          <div class="cust-id-line">Trạm cấp điện: <strong>TBA ${s.name}</strong></div>
        </div>
        <span class="status-pill ${meta.pillClass}">${meta.label}</span>
      </div>
      <div class="cust-highlight">${highlightHtml}</div>
      <div class="cust-footer-act">
        <button type="button" class="link-action" id="focusCustomerStationBtn">Xem khu vực trên bản đồ →</button>
      </div>
    `;

    document.getElementById("focusCustomerStationBtn").addEventListener("click", () => {
      focusCustomerAndStation(c, s);
    });
  }

  function shortTime(dtStr) {
    if (!dtStr) return "";
    // Convert "22/12/2026 11:30" -> "11:30 (22/12)" for compact single-line card display
    const m = dtStr.match(/^(\d{2}\/\d{2})\/\d{4}\s+(\d{2}:\d{2})$/);
    return m ? `${m[2]} (${m[1]})` : dtStr;
  }

  function renderStationList() {
    renderHierarchyNav();

    // Level 1: Đơn vị điện lực
    if (state.drillLevel === "unit") {
      const units = getUnitsSummary().filter(
        (u) => state.statusFilter === "all" || u.status === state.statusFilter
      );
      if (!units.length) {
        els.stationList.innerHTML = `<div class="empty-state">Không có đơn vị điện lực nào khớp bộ lọc trạng thái.</div>`;
        return;
      }
      els.stationList.innerHTML = units
        .map((u) => {
          const meta = statusMeta(u.status);
          const breakdown = [];
          if (u.outageCount) breakdown.push(`<strong>${u.outageCount}</strong> sự cố`);
          if (u.scheduledCount) breakdown.push(`<strong>${u.scheduledCount}</strong> lịch cắt`);
          const detailText = breakdown.length ? breakdown.join(" · ") : "Tất cả trạm ổn định";

          return `
            <article class="station-card" data-unit-id="${u.id}">
              <div class="card-row-top">
                <div>
                  <div class="record-title">${u.name}</div>
                  <div class="record-sub">${u.wardCount} phường · ${u.stationCount} trạm biến áp</div>
                </div>
                <span class="status-pill ${meta.pillClass}">${meta.label}</span>
              </div>
              <div class="card-row-meta">
                <span class="meta-inline">${ICONS.users} ${u.customerCount} khách hàng</span>
                <span class="drill-hint">${detailText} →</span>
              </div>
            </article>
          `;
        })
        .join("");

      els.stationList.querySelectorAll("[data-unit-id]").forEach((card) => {
        card.addEventListener("click", () => drillToUnit(card.dataset.unitId, true));
      });
      return;
    }

    // Level 2: Phường / Khu vực (3 wards with active data on top + 12 other Da Nang wards below)
    if (state.drillLevel === "ward") {
      const wards = getWardsSummary().filter(
        (w) => state.statusFilter === "all" || w.status === state.statusFilter
      );
      if (!wards.length) {
        els.stationList.innerHTML = `<div class="empty-state">Không có phường nào khớp bộ lọc trạng thái.</div>`;
        return;
      }

      const activeWards = wards.filter((w) => w.hasData);
      const otherWards = wards.filter((w) => !w.hasData);

      const renderWardCard = (w) => {
        const meta = statusMeta(w.status);
        const breakdown = [];
        if (w.outageCount) breakdown.push(`<strong>${w.outageCount}</strong> sự cố`);
        if (w.scheduledCount) breakdown.push(`<strong>${w.scheduledCount}</strong> lịch cắt`);
        const detailText = w.hasData
          ? breakdown.length
            ? `${breakdown.join(" · ")} →`
            : `Vận hành bình thường →`
          : `Xem ranh giới →`;

        return `
          <article class="station-card ${w.hasData ? "" : "ward-muted"}" data-ward-name="${w.name}">
            <div class="card-row-top">
              <div>
                <div class="record-title">${w.name}</div>
                <div class="record-sub">${w.hasData ? `${UNIT_NAME} · ${w.stationCount} trạm biến áp` : `${UNIT_NAME} · Chưa có trạm mẫu`}</div>
              </div>
              <span class="status-pill ${meta.pillClass}">${meta.label}</span>
            </div>
            <div class="card-row-meta">
              <span class="meta-inline">${ICONS.users} ${w.customerCount} khách hàng</span>
              <span class="drill-hint">${detailText}</span>
            </div>
          </article>
        `;
      };

      let html = activeWards.map(renderWardCard).join("");
      if (otherWards.length) {
        html += `<div class="ward-group-divider">Các phường/xã khác tại Đà Nẵng (${otherWards.length})</div>`;
        html += otherWards.map(renderWardCard).join("");
      }
      els.stationList.innerHTML = html;

      els.stationList.querySelectorAll("[data-ward-name]").forEach((card) => {
        card.addEventListener("click", () => drillToWard(card.dataset.wardName, true));
      });
      return;
    }

    // Level 3: Từng Trạm biến áp
    const list = getFilteredStations();
    if (!list.length) {
      els.stationList.innerHTML = `<div class="empty-state">Không có trạm biến áp nào khớp điều kiện tra cứu.</div>`;
      return;
    }

    els.stationList.innerHTML = list
      .map((s) => {
        const meta = statusMeta(s.status);
        const isSelected = state.selectedStationId === s.id;
        const timeInfo =
          s.status === "outage"
            ? `Dự kiến có điện: <strong>${shortTime(s.est_restore)}</strong>`
            : s.status === "scheduled"
            ? `Lịch cắt: <strong>${shortTime(s.start_time)}</strong>`
            : `Vận hành bình thường`;

        return `
          <article class="station-card ${isSelected ? "selected" : ""}" data-id="${s.id}">
            <div class="card-row-top">
              <div>
                <div class="record-title">TBA ${s.name}</div>
                <div class="record-sub">${s.ward}</div>
              </div>
              <span class="status-pill ${meta.pillClass}">${meta.label}</span>
            </div>
            <div class="card-row-meta">
              <span class="meta-inline">${ICONS.users} ${s.customer_count} khách hàng</span>
              <span>${timeInfo}</span>
            </div>
          </article>
        `;
      })
      .join("");

    els.stationList.querySelectorAll(".station-card[data-id]").forEach((card) => {
      card.addEventListener("click", () => selectStation(card.dataset.id, true));
    });
  }

  function renderScheduleList() {
    const items = stations
      .filter((s) => {
        if (!stationMatchesWard(s)) return false;
        if (s.status !== "outage" && s.status !== "scheduled") return false;
        if (state.scheduleTypeFilter !== "all" && s.status !== state.scheduleTypeFilter) return false;
        return true;
      })
      .sort((a, b) => {
        const ord = { outage: 0, scheduled: 1 };
        return ord[a.status] - ord[b.status] || (a.start_time || "").localeCompare(b.start_time || "");
      });

    if (!items.length) {
      els.scheduleList.innerHTML = `<div class="empty-state">Không có lịch tạm ngừng cung cấp điện hoặc sự cố nào trong khu vực đã chọn.</div>`;
      return;
    }

    els.scheduleList.innerHTML = items
      .map((s) => {
        const meta = statusMeta(s.status);
        return `
          <article class="schedule-card" data-id="${s.id}">
            <div class="card-row-top">
              <div>
                <div class="record-title">TBA ${s.name}</div>
                <div class="record-sub">${s.ward} · ${s.customer_count} KH</div>
              </div>
              <span class="status-pill ${meta.pillClass}">${meta.short}</span>
            </div>
            <div class="schedule-window">
              ${ICONS.clock}
              <span><strong>${s.start_time}</strong> đến <strong>${s.est_restore}</strong></span>
            </div>
            <div class="schedule-desc">${s.reason}</div>
          </article>
        `;
      })
      .join("");

    els.scheduleList.querySelectorAll(".schedule-card").forEach((card) => {
      card.addEventListener("click", () => selectStation(card.dataset.id, true));
    });
  }

  function renderDetailDrawer() {
    const s = getStationById(state.selectedStationId);
    if (!s) {
      els.detailDrawer.classList.add("hidden");
      els.detailDrawer.innerHTML = "";
      return;
    }

    const meta = statusMeta(s.status);
    const step = Number(s.progress_step || 1);
    const stepClass = (idx) => (step > idx ? "done" : step === idx ? "current" : "");

    const stepperHtml =
      s.status === "outage"
        ? `
        <div class="stepper">
          <div class="step-item ${stepClass(1)}">1. Tiếp nhận</div>
          <div class="step-item ${stepClass(2)}">2. Đang xử lý</div>
          <div class="step-item ${stepClass(3)}">3. Đóng điện</div>
        </div>`
        : "";

    const simProgressHtml =
      state.demoMode && s.status === "outage"
        ? `
        <div class="sim-progress-row">
          <span>Tiến độ khắc phục:</span>
          <div class="sim-step-btns">
            <button type="button" class="sim-step-btn ${step === 1 ? "active" : ""}" data-step="1">Bước 1</button>
            <button type="button" class="sim-step-btn ${step === 2 ? "active" : ""}" data-step="2">Bước 2</button>
            <button type="button" class="sim-step-btn ${step === 3 ? "active" : ""}" data-step="3">Bước 3</button>
          </div>
        </div>`
        : "";

    const simHtml = state.demoMode
      ? `
        <div class="sim-box">
          <h4>Bảng điều khiển mô phỏng kịch bản (Tự đổi màu vùng Vector)</h4>
          <div class="sim-actions">
            <button type="button" class="sim-btn ${s.status === "outage" ? "active" : ""}" data-sim="outage">Sự cố mất điện</button>
            <button type="button" class="sim-btn ${s.status === "scheduled" ? "active" : ""}" data-sim="scheduled">Lịch kế hoạch</button>
            <button type="button" class="sim-btn ${s.status === "normal" ? "active" : ""}" data-sim="normal">Cấp điện ổn định</button>
          </div>
          ${simProgressHtml}
        </div>`
      : "";

    const wardsDisplay = (s.wards && s.wards.length ? s.wards : [s.ward]).join(", ");

    els.detailDrawer.classList.remove("hidden");
    els.detailDrawer.innerHTML = `
      <div class="drawer-header">
        <div>
          <span class="status-pill ${meta.pillClass}">${meta.label}</span>
          <h3 class="drawer-title">TBA ${s.name}</h3>
          <div class="drawer-sub">Khu vực: <strong>${s.ward}</strong></div>
        </div>
        <button type="button" class="icon-btn" id="closeDrawerBtn" aria-label="Đóng">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
            <line x1="18" y1="6" x2="6" y2="18" stroke-linecap="round" />
            <line x1="6" y1="6" x2="18" y2="18" stroke-linecap="round" />
          </svg>
        </button>
      </div>

      <div class="drawer-body">
        <div class="status-banner ${meta.bannerClass}">
          <div class="banner-row">
            <span>Hình thức</span>
            <strong>${s.outage_type}</strong>
          </div>
          ${
            s.start_time
              ? `<div class="banner-row"><span>Thời gian bắt đầu</span><strong>${s.start_time}</strong></div>`
              : ""
          }
          ${
            s.est_restore
              ? `<div class="banner-row"><span>Dự kiến cấp điện lại</span><strong>${s.est_restore}</strong></div>`
              : ""
          }
          ${
            s.duration_text
              ? `<div class="banner-row"><span>Thời lượng dự kiến</span><strong>${s.duration_text}</strong></div>`
              : ""
          }
          <div class="banner-reason">${s.reason}</div>
          ${stepperHtml}
        </div>

        <div class="meta-grid">
          <div class="meta-tile">
            <div class="meta-tile-label">Khu vực phục vụ</div>
            <div class="meta-tile-val">${wardsDisplay}</div>
          </div>
          <div class="meta-tile">
            <div class="meta-tile-label">Quy mô ảnh hưởng</div>
            <div class="meta-tile-val">${s.customer_count} khách hàng</div>
          </div>
        </div>

        ${simHtml}
      </div>
    `;

    document.getElementById("closeDrawerBtn").addEventListener("click", () => {
      state.selectedStationId = null;
      renderAll();
    });

    els.detailDrawer.querySelectorAll(".sim-btn").forEach((btn) => {
      btn.addEventListener("click", () => simulateStationStatus(s.id, btn.dataset.sim));
    });

    els.detailDrawer.querySelectorAll(".sim-step-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        s.progress_step = Number(btn.dataset.step);
        renderDetailDrawer();
      });
    });
  }

  function simulateStationStatus(stationId, newStatus) {
    const s = getStationById(stationId);
    if (!s) return;
    const now = new Date();
    const restoreOutage = new Date(now.getTime() + 2 * 60 * 60 * 1000);
    const tomorrowStart = new Date(now.getFullYear(), now.getMonth(), now.getDate() + 1, 7, 30);
    const tomorrowEnd = new Date(now.getFullYear(), now.getMonth(), now.getDate() + 1, 10, 30);

    s.status = newStatus;
    if (newStatus === "outage") {
      s.outage_type = "Sự cố lưới điện";
      s.reason = "Sự cố đột xuất trên nhánh đường dây hạ áp sau trạm; lực lượng vận hành đang kiểm tra và khắc phục.";
      s.start_time = formatDateTime(now);
      s.est_restore = formatDateTime(restoreOutage);
      s.progress_step = 2;
    } else if (newStatus === "scheduled") {
      s.outage_type = "Ngừng điện theo kế hoạch";
      s.reason = "Lịch bảo trì, thí nghiệm định kỳ thiết bị đóng cắt và vệ sinh cách điện tại trạm biến áp.";
      s.start_time = formatDateTime(tomorrowStart);
      s.est_restore = formatDateTime(tomorrowEnd);
      s.progress_step = 0;
    } else {
      s.outage_type = "Cấp điện ổn định";
      s.reason = "Trạm biến áp vận hành bình thường, chưa ghi nhận sự cố hay lịch ngừng cấp điện.";
      s.start_time = null;
      s.est_restore = null;
      s.progress_step = 0;
    }
    els.updatedAtText.textContent = `Đồng bộ: ${formatDateTime(now)}`;
    renderAll();
  }

  function selectStation(stationId, fly = true) {
    const s = getStationById(stationId);
    if (!s) return;
    if (state.selectedStationId !== stationId) {
      state.drawerCustQuery = "";
      if (state.matchedCustomer && state.matchedCustomer.station_id !== stationId) {
        state.matchedCustomer = null;
        state.matchedCustomersList = [];
      }
    }
    state.drillLevel = "station";
    state.unitFilter = "pc_danang";
    if (state.wardFilter === "all") {
      state.wardFilter = s.ward;
    }
    state.selectedStationId = stationId;
    syncAreaSelects();
    renderAll();
    if (fly) {
      flyToStationSmart(s, true);
    }
  }

  function focusCustomerAndStation(c, s) {
    if (!s) return;
    if (c && c.lat && c.lon) {
      const bounds = new maplibregl.LngLatBounds();
      bounds.extend([s.lon, s.lat]);
      bounds.extend([c.lon, c.lat]);
      runProgrammaticMove(() => {
        map.fitBounds(bounds, {
          padding: {
            top: 90,
            bottom: 100,
            left: 90,
            right: state.selectedStationId && window.innerWidth > 768 ? 460 : 90,
          },
          maxZoom: 17.5,
          duration: 650,
        });
      });
    } else {
      flyToStationSmart(s, true);
    }
  }

  function handleSearch(rawValue) {
    const q = rawValue.trim();
    state.searchQuery = q;
    els.clearSearchBtn.classList.toggle("hidden", !q);

    // Privacy-first: ONLY exact MaKhachHang matches unlock customer name & station
    const exactCust = lookupCustomerByExactCode(q);
    state.matchedCustomer = exactCust;
    state.matchedCustomersList = [];

    if (exactCust) {
      const st = getStationById(exactCust.station_id);
      state.statusFilter = "all";
      state.drillLevel = "station";
      state.unitFilter = "pc_danang";
      state.wardFilter = st ? st.ward : "all";
      syncAreaSelects();
      syncFilterChips();
      state.selectedStationId = exactCust.station_id;
      renderAll();
      if (st) focusCustomerAndStation(exactCust, st);
      return;
    }

    if (q) {
      state.drillLevel = "station";
      state.unitFilter = "pc_danang";
      state.wardFilter = "all";
      syncAreaSelects();
      renderAll();
      fitVisibleStations(true);
      return;
    }

    renderAll();
  }

  function syncFilterChips() {
    document.querySelectorAll(".chip-filter").forEach((p) => {
      p.classList.toggle("active", p.dataset.filter === state.statusFilter);
    });
  }

  function runOutageSelfCheck() {
    const q = els.reportCustInput.value.trim().toUpperCase();
    if (!q) {
      els.reportCheckResult.innerHTML = `Vui lòng nhập <strong>Mã khách hàng</strong> để kiểm tra.`;
      return;
    }
    const cust = lookupCustomerByExactCode(q);
    if (!cust) {
      els.reportCheckResult.innerHTML = `Không tìm thấy Mã khách hàng <strong>${q}</strong> trong danh mục khu vực hiện tại. Quý khách vui lòng kiểm tra lại mã trên hóa đơn hoặc gọi <strong>1900 1909</strong>.`;
      return;
    }
    const st = getStationById(cust.station_id);
    const meta = statusMeta(st.status);
    if (st.status === "outage") {
      els.reportCheckResult.innerHTML = `
        <div><span class="status-pill ${meta.pillClass}">${meta.label}</span> <strong>${cust.name}</strong></div>
        <div style="margin-top:6px;">Hệ thống EVNCPC <strong>đã ghi nhận sự cố</strong> tại khu vực trạm biến áp <strong>${st.name}</strong> và đội vận hành đang xử lý ngoài hiện trường.</div>
        <div style="margin-top:4px;">Dự kiến cấp điện trở lại: <strong>${st.est_restore}</strong>. Quý khách không cần gửi lại yêu cầu báo mất điện.</div>
      `;
    } else if (st.status === "scheduled") {
      els.reportCheckResult.innerHTML = `
        <div><span class="status-pill ${meta.pillClass}">${meta.label}</span> <strong>${cust.name}</strong></div>
        <div style="margin-top:6px;">Khu vực trạm biến áp <strong>${st.name}</strong> có lịch tạm ngừng cấp điện từ <strong>${st.start_time}</strong> đến <strong>${st.est_restore}</strong>.</div>
        <div style="margin-top:4px;">Lý do: ${st.reason}</div>
      `;
    } else {
      els.reportCheckResult.innerHTML = `
        <div><span class="status-pill ${meta.pillClass}">${meta.label}</span> <strong>${cust.name}</strong></div>
        <div style="margin-top:6px;">Trạm biến áp <strong>${st.name}</strong> hiện đang <strong>cấp điện bình thường</strong>. Nếu riêng hộ gia đình Quý khách bị mất điện, vui lòng kiểm tra aptomat trong nhà hoặc gọi ngay <strong>1900 1909</strong> để báo sự cố nhánh lẻ.</div>
      `;
    }
  }

  function renderAll() {
    renderSummaryCounts();
    renderCustomerCard();
    renderStationList();
    renderScheduleList();
    renderMapLayers();
    renderDetailDrawer();
  }

  // Event Listeners
  els.searchInput.addEventListener("input", (e) => handleSearch(e.target.value));
  els.clearSearchBtn.addEventListener("click", () => {
    els.searchInput.value = "";
    handleSearch("");
  });

  if (els.unitSelect) {
    els.unitSelect.addEventListener("change", (e) => {
      if (e.target.value === "all") {
        drillToRoot(true);
      } else {
        drillToUnit(e.target.value, true);
      }
    });
  }

  els.wardSelect.addEventListener("change", (e) => {
    const val = e.target.value;
    if (val === "all") {
      drillToUnit("pc_danang", true);
    } else {
      drillToWard(val, true);
    }
  });

  document.querySelectorAll(".bm-btn").forEach((btn) => {
    btn.addEventListener("click", () => setBasemap(btn.dataset.basemap));
  });

  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.activeTab = btn.dataset.tab;
      document.querySelectorAll(".tab-btn").forEach((b) => {
        const active = b.dataset.tab === state.activeTab;
        b.classList.toggle("active", active);
        b.setAttribute("aria-selected", active ? "true" : "false");
      });
      els.panelStations.classList.toggle("active", state.activeTab === "stations");
      els.panelSchedules.classList.toggle("active", state.activeTab === "schedules");
    });
  });

  document.querySelectorAll(".chip-filter").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.statusFilter = btn.dataset.filter;
      state.matchedCustomer = null;
      syncFilterChips();
      if (state.activeTab !== "stations") {
        document.querySelector('.tab-btn[data-tab="stations"]').click();
      }
      renderAll();
      if (state.drillLevel === "station") {
        fitVisibleStations(true);
      }
    });
  });

  document.querySelectorAll(".sched-chip").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.scheduleTypeFilter = btn.dataset.sfilter;
      document.querySelectorAll(".sched-chip").forEach((b) => {
        b.classList.toggle("active", b.dataset.sfilter === state.scheduleTypeFilter);
      });
      renderScheduleList();
    });
  });

  els.fitAllBtn.addEventListener("click", () => {
    state.statusFilter = "all";
    syncFilterChips();
    drillToRoot(true);
  });

  els.toggleHeatmapBtn.addEventListener("click", () => {
    state.showHeatmap = !state.showHeatmap;
    els.toggleHeatmapBtn.classList.toggle("active", state.showHeatmap);
    syncHeatmapVisibility();
  });

  els.toggleCustomersBtn.addEventListener("click", () => {
    state.showCustomers = !state.showCustomers;
    els.toggleCustomersBtn.classList.toggle("active", state.showCustomers);
    syncCustomerDotsVisibility();
  });

  els.toggleLabelsBtn.addEventListener("click", () => {
    state.showLabels = !state.showLabels;
    els.toggleLabelsBtn.classList.toggle("active", state.showLabels);
    renderMarkers();
  });

  els.locateMeBtn.addEventListener("click", locateUserPosition);

  els.reportOutageBtn.addEventListener("click", () => {
    if (state.matchedCustomer) {
      els.reportCustInput.value = state.matchedCustomer.id;
      runOutageSelfCheck();
    }
    els.reportModal.classList.remove("hidden");
  });

  els.closeReportBtn.addEventListener("click", () => els.reportModal.classList.add("hidden"));
  els.reportModal.addEventListener("click", (e) => {
    if (e.target === els.reportModal) els.reportModal.classList.add("hidden");
  });
  els.checkCustStatusBtn.addEventListener("click", runOutageSelfCheck);
  els.reportCustInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter") runOutageSelfCheck();
  });

  // Boot UI immediately while WebGL map tiles load
  populateWardSelect();
  syncAreaSelects();
  renderSummaryCounts();
  renderStationList();
  renderScheduleList();
})();
