/* Click-to-zoom lightbox for Mermaid diagrams and large content images.
 *
 * Zensical renders Mermaid SVGs inside a closed Shadow DOM lazily when each
 * block enters the viewport. Raw diagram sources are emitted at staging time
 * into assets/mermaid-sources.js (window.SONGBIRD_MERMAID_SOURCES), so this
 * viewer can re-render any clicked diagram into an open modal and serialize a
 * self-contained SVG blob for "Open in new tab".
 */
(function () {
  "use strict";

  const MIN_IMG_SIZE = 150;
  const MIN_SCALE = 0.15;
  const MAX_SCALE = 4.0;
  const ZOOM_STEP = 1.25;
  const STAGE_PAD = 48;

  const ZOOM_ICON =
    '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" ' +
    'stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
    '<circle cx="11" cy="11" r="7"></circle>' +
    '<line x1="21" y1="21" x2="16.65" y2="16.65"></line>' +
    '<line x1="11" y1="8" x2="11" y2="14"></line>' +
    '<line x1="8" y1="11" x2="14" y2="11"></line>' +
    "</svg>";

  const EXTERNAL_ICON =
    '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" ' +
    'stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
    '<path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"></path>' +
    '<polyline points="15 3 21 3 21 9"></polyline>' +
    '<line x1="10" y1="14" x2="21" y2="3"></line>' +
    "</svg>";

  let renderSeq = 0;
  let activeModal = null;

  function pageKey() {
    let basePath = "/";
    if (typeof window.__md_scope !== "undefined" && window.__md_scope.pathname) {
      basePath = window.__md_scope.pathname;
    } else {
      const cfg = document.getElementById("__config");
      if (cfg) {
        try {
          const parsed = JSON.parse(cfg.textContent);
          basePath = new URL(parsed.base || ".", location.href).pathname;
        } catch (_) {
          basePath = "/";
        }
      }
    }
    if (!basePath.endsWith("/")) basePath += "/";
    let rel = location.pathname;
    if (rel.startsWith(basePath)) {
      rel = rel.slice(basePath.length);
    } else {
      rel = rel.replace(/^\/+/, "");
    }
    rel = rel.replace(/\/?index\.html$/, "").replace(/\.html$/, "").replace(/^\/+|\/+$/g, "");
    try {
      return decodeURIComponent(rel);
    } catch (_) {
      return rel;
    }
  }

  function nearestHeading(el) {
    let node = el;
    while (node && node.tagName !== "ARTICLE") {
      let prev = node.previousElementSibling;
      while (prev) {
        if (/^H[1-6]$/.test(prev.tagName)) {
          return prev.textContent.replace(/¶/g, "").trim();
        }
        const nested = prev.querySelector && prev.querySelector("h1, h2, h3, h4, h5, h6");
        if (nested) {
          return nested.textContent.replace(/¶/g, "").trim();
        }
        prev = prev.previousElementSibling;
      }
      node = node.parentElement;
    }
    return "";
  }

  function parseViewBox(svgEl) {
    const raw = svgEl.getAttribute("viewBox");
    if (raw) {
      const parts = raw.trim().split(/[\s,]+/).map(Number);
      if (parts.length === 4 && parts.every(Number.isFinite) && parts[2] > 0 && parts[3] > 0) {
        return { w: parts[2], h: parts[3] };
      }
    }
    const rect = svgEl.getBoundingClientRect();
    return { w: rect.width || 800, h: rect.height || 600 };
  }

  function buildStandaloneSvgBlobUrl(svgEl, natW, natH) {
    const clone = svgEl.cloneNode(true);
    clone.setAttribute("xmlns", "http://www.w3.org/2000/svg");
    clone.setAttribute("width", String(Math.round(natW)));
    clone.setAttribute("height", String(Math.round(natH)));

    const bodyStyle = getComputedStyle(document.body);
    const rootStyle = getComputedStyle(document.documentElement);
    const readVar = (name) =>
      bodyStyle.getPropertyValue(name).trim() || rootStyle.getPropertyValue(name).trim();

    const serialized = new XMLSerializer().serializeToString(clone);
    const varNames = new Set();
    const re = /var\(\s*(--[a-zA-Z0-9_-]+)/g;
    let m;
    while ((m = re.exec(serialized)) !== null) {
      varNames.add(m[1]);
    }
    const declarations = [];
    for (const name of varNames) {
      const val = readVar(name);
      if (val) declarations.push(`${name}: ${val};`);
    }
    const bg = readVar("--md-default-bg-color") || "#ffffff";
    clone.setAttribute("style", `max-width:none;background-color:${bg};`);

    const ns = "http://www.w3.org/2000/svg";
    const varStyle = document.createElementNS(ns, "style");
    varStyle.textContent = `:root { ${declarations.join(" ")} } svg { background-color: ${bg}; }`;
    clone.insertBefore(varStyle, clone.firstChild);

    const xml =
      '<?xml version="1.0" encoding="UTF-8"?>\n' +
      new XMLSerializer().serializeToString(clone);
    const blob = new Blob([xml], { type: "image/svg+xml;charset=utf-8" });
    return URL.createObjectURL(blob);
  }

  function clampScale(s) {
    return Math.min(MAX_SCALE, Math.max(MIN_SCALE, s));
  }

  function closeModal() {
    if (!activeModal) return;
    const { overlay, onKey, trigger } = activeModal;
    document.removeEventListener("keydown", onKey, true);
    overlay.remove();
    document.body.classList.remove("sb-zoom-open");
    activeModal = null;
    if (trigger && typeof trigger.focus === "function") {
      try {
        trigger.focus({ preventScroll: true });
      } catch (_) {
        // Element may have been detached.
      }
    }
  }

  function openModal({ title, trigger, kind, mermaidSource, imgSrc, imgAlt }) {
    closeModal();

    const overlay = document.createElement("div");
    overlay.className = "sb-zoom-overlay";
    overlay.setAttribute("role", "dialog");
    overlay.setAttribute("aria-modal", "true");

    const titleId = `sb-zoom-title-${++renderSeq}`;
    overlay.setAttribute("aria-labelledby", titleId);

    const dialog = document.createElement("div");
    dialog.className = "sb-zoom-dialog";

    const bar = document.createElement("div");
    bar.className = "sb-zoom-bar";

    const titleEl = document.createElement("div");
    titleEl.className = "sb-zoom-title";
    titleEl.id = titleId;
    titleEl.textContent = title || "Diagram";

    const controls = document.createElement("div");
    controls.className = "sb-zoom-controls";

    const mkBtn = (label, text, cls) => {
      const b = document.createElement("button");
      b.type = "button";
      b.className = "sb-zoom-ctl" + (cls ? " " + cls : "");
      b.setAttribute("aria-label", label);
      b.title = label;
      b.textContent = text;
      return b;
    };

    const btnOut = mkBtn("Zoom out (−)", "−");
    const pctEl = mkBtn("Reset to 100% (0)", "100%", "sb-zoom-pct");
    const btnIn = mkBtn("Zoom in (+)", "+");
    const btnFit = mkBtn("Fit to screen (F)", "Fit");

    const openLink = document.createElement("a");
    openLink.className = "sb-zoom-ctl sb-zoom-newtab";
    openLink.target = "_blank";
    openLink.rel = "noopener";
    openLink.title = "Open in new tab";
    openLink.setAttribute("aria-label", "Open in new tab");
    openLink.innerHTML = `${EXTERNAL_ICON}<span>New tab</span>`;
    openLink.hidden = true;

    const btnClose = mkBtn("Close (Esc)", "×", "sb-zoom-close");

    controls.append(btnOut, pctEl, btnIn, btnFit, openLink, btnClose);
    bar.append(titleEl, controls);

    const stage = document.createElement("div");
    stage.className = "sb-zoom-stage";

    const canvas = document.createElement("div");
    canvas.className = "sb-zoom-canvas";

    const status = document.createElement("div");
    status.className = "sb-zoom-status";
    status.textContent = "Loading…";
    canvas.appendChild(status);
    stage.appendChild(canvas);

    dialog.append(bar, stage);
    overlay.appendChild(dialog);
    document.body.appendChild(overlay);
    document.body.classList.add("sb-zoom-open");

    let targetEl = null;
    let natW = 0;
    let natH = 0;
    let scale = 1;

    const applyScale = (nextScale, anchorX, anchorY) => {
      if (!targetEl || !natW || !natH) return;
      const prevW = natW * scale;
      const prevH = natH * scale;
      scale = clampScale(nextScale);
      const newW = natW * scale;
      const newH = natH * scale;

      const stageRect = stage.getBoundingClientRect();
      let relX = 0.5;
      let relY = 0.5;
      if (typeof anchorX === "number" && typeof anchorY === "number" && prevW > 0 && prevH > 0) {
        const ax = anchorX - stageRect.left;
        const ay = anchorY - stageRect.top;
        relX = (stage.scrollLeft + ax) / Math.max(prevW + STAGE_PAD, 1);
        relY = (stage.scrollTop + ay) / Math.max(prevH + STAGE_PAD, 1);
      }

      if (kind === "mermaid") {
        targetEl.removeAttribute("width");
        targetEl.removeAttribute("height");
      }
      targetEl.style.width = `${newW}px`;
      targetEl.style.height = `${newH}px`;
      targetEl.style.maxWidth = "none";
      pctEl.textContent = `${Math.round(scale * 100)}%`;

      if (typeof anchorX === "number" && typeof anchorY === "number") {
        const ax = anchorX - stageRect.left;
        const ay = anchorY - stageRect.top;
        stage.scrollLeft = relX * (newW + STAGE_PAD) - ax;
        stage.scrollTop = relY * (newH + STAGE_PAD) - ay;
      }
    };

    const fitScale = () => {
      if (!natW || !natH) return 1;
      const availW = Math.max(stage.clientWidth - STAGE_PAD, 120);
      const availH = Math.max(stage.clientHeight - STAGE_PAD, 120);
      return clampScale(Math.min(availW / natW, availH / natH, 1.0));
    };

    const setActual = () => {
      applyScale(1);
    };

    const setFit = () => {
      applyScale(fitScale());
    };

    btnOut.addEventListener("click", () => {
      applyScale(scale / ZOOM_STEP);
    });
    btnIn.addEventListener("click", () => {
      applyScale(scale * ZOOM_STEP);
    });
    pctEl.addEventListener("click", setActual);
    btnFit.addEventListener("click", setFit);
    btnClose.addEventListener("click", closeModal);

    overlay.addEventListener("click", (e) => {
      if (e.target === overlay) closeModal();
    });

    stage.addEventListener("dblclick", (e) => {
      if (e.target.closest("a")) return;
      if (Math.abs(scale - 1) < 0.02) {
        setFit();
      } else {
        setActual();
      }
    });

    stage.addEventListener(
      "wheel",
      (e) => {
        if (!e.ctrlKey && !e.metaKey) return;
        e.preventDefault();
        const factor = e.deltaY < 0 ? 1.15 : 1 / 1.15;
        applyScale(scale * factor, e.clientX, e.clientY);
      },
      { passive: false }
    );

    // Drag-to-pan for large diagrams.
    let dragging = false;
    let startX = 0;
    let startY = 0;
    let startSL = 0;
    let startST = 0;

    stage.addEventListener("pointerdown", (e) => {
      if (e.button !== 0 || e.target.closest("a, button")) return;
      dragging = true;
      startX = e.clientX;
      startY = e.clientY;
      startSL = stage.scrollLeft;
      startST = stage.scrollTop;
      stage.classList.add("is-dragging");
      stage.setPointerCapture(e.pointerId);
    });
    stage.addEventListener("pointermove", (e) => {
      if (!dragging) return;
      stage.scrollLeft = startSL - (e.clientX - startX);
      stage.scrollTop = startST - (e.clientY - startY);
    });
    const stopDrag = (e) => {
      if (!dragging) return;
      dragging = false;
      stage.classList.remove("is-dragging");
      if (stage.hasPointerCapture && stage.hasPointerCapture(e.pointerId)) {
        stage.releasePointerCapture(e.pointerId);
      }
    };
    stage.addEventListener("pointerup", stopDrag);
    stage.addEventListener("pointercancel", stopDrag);

    const onKey = (e) => {
      if (e.key === "Escape") {
        e.preventDefault();
        closeModal();
      } else if (e.key === "+" || e.key === "=") {
        e.preventDefault();
        applyScale(scale * ZOOM_STEP);
      } else if (e.key === "-" || e.key === "_") {
        e.preventDefault();
        applyScale(scale / ZOOM_STEP);
      } else if (e.key === "0") {
        e.preventDefault();
        setActual();
      } else if (e.key === "f" || e.key === "F") {
        e.preventDefault();
        setFit();
      }
    };
    document.addEventListener("keydown", onKey, true);

    activeModal = { overlay, onKey, trigger };
    btnClose.focus({ preventScroll: true });

    if (kind === "mermaid") {
      if (typeof window.mermaid === "undefined" || typeof window.mermaid.render !== "function") {
        status.textContent = "Diagram renderer is still loading — please try again in a moment.";
        return;
      }
      const id = `sb_zoom_svg_${renderSeq}`;
      window.mermaid
        .render(id, mermaidSource)
        .then(({ svg }) => {
          if (!activeModal || activeModal.overlay !== overlay) return;
          canvas.innerHTML = svg;
          const svgEl = canvas.querySelector("svg");
          if (!svgEl) {
            canvas.innerHTML = '<div class="sb-zoom-status">Could not render diagram.</div>';
            return;
          }
          const vb = parseViewBox(svgEl);
          natW = vb.w;
          natH = vb.h;
          targetEl = svgEl;
          applyScale(1);

          try {
            openLink.href = buildStandaloneSvgBlobUrl(svgEl, natW, natH);
            openLink.hidden = false;
          } catch (_) {
            openLink.hidden = true;
          }
        })
        .catch(() => {
          const orphan = document.getElementById("d" + id);
          if (orphan) orphan.remove();
          if (!activeModal || activeModal.overlay !== overlay) return;
          canvas.innerHTML = '<div class="sb-zoom-status">Could not render diagram.</div>';
        });
    } else if (kind === "image") {
      const resolveSvgSize = async (url, fallbackW, fallbackH) => {
        if (!/\.svg(?:[?#]|$)/i.test(url)) {
          return { w: fallbackW, h: fallbackH };
        }
        try {
          const parsedUrl = new URL(url, location.href);
          if (parsedUrl.origin !== location.origin) {
            return { w: fallbackW, h: fallbackH };
          }
          const resp = await fetch(parsedUrl.href);
          if (!resp.ok) return { w: fallbackW, h: fallbackH };
          const text = await resp.text();
          const doc = new DOMParser().parseFromString(text, "image/svg+xml");
          const vb = parseViewBox(doc.documentElement);
          if (vb.w > 0 && vb.h > 0) return vb;
        } catch (_) {
          // Cross-origin, file://, or unparseable SVG — fall back to intrinsic/displayed size.
        }
        return { w: fallbackW, h: fallbackH };
      };

      const img = document.createElement("img");
      img.alt = imgAlt || "";
      img.draggable = false;
      img.addEventListener("load", () => {
        const inlineW = trigger && trigger.parentElement ? trigger.parentElement.getBoundingClientRect().width : 0;
        const fallbackW = Math.max(img.naturalWidth || 0, inlineW || 0, 1);
        const ratio = img.naturalWidth && img.naturalHeight ? img.naturalHeight / img.naturalWidth : 9 / 16;
        const fallbackH = fallbackW * ratio;

        resolveSvgSize(imgSrc, fallbackW, fallbackH).then((size) => {
          if (!activeModal || activeModal.overlay !== overlay) return;
          natW = size.w;
          natH = size.h;
          targetEl = img;
          canvas.innerHTML = "";
          canvas.appendChild(img);
          applyScale(1);
          openLink.href = imgSrc;
          openLink.hidden = false;
        });
      });
      img.addEventListener("error", () => {
        if (!activeModal || activeModal.overlay !== overlay) return;
        status.textContent = "Could not load image.";
      });
      img.src = imgSrc;
    }
  }

  function makeFrame(el, extraClass, label, onOpen) {
    const frame = document.createElement("div");
    frame.className = "sb-zoom-frame " + extraClass;
    el.parentNode.insertBefore(frame, el);
    frame.appendChild(el);

    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "sb-zoom-btn";
    btn.title = label;
    btn.setAttribute("aria-label", label);
    btn.innerHTML = ZOOM_ICON;
    frame.appendChild(btn);

    btn.addEventListener("click", (e) => {
      e.preventDefault();
      e.stopPropagation();
      onOpen(btn);
    });

    frame.addEventListener("click", (e) => {
      if (e.target.closest("a, button")) return;
      const sel = window.getSelection && window.getSelection().toString();
      if (sel) return;
      onOpen(btn);
    });

    return frame;
  }

  function norm(s) {
    return (s || "").replace(/\s+/g, " ").trim();
  }

  function attachMermaid(article) {
    const map = window.SONGBIRD_MERMAID_SOURCES || {};
    const sources = map[pageKey()] || [];
    const normSources = sources.map(norm);

    // Zensical removes the "mermaid" class from <pre> while awaiting Mermaid
    // from unpkg and restores it on the replacement <div>. Match both
    // .mermaid elements and in-flight <pre> blocks whose text matches a
    // known diagram source for this page.
    const candidates = Array.from(article.querySelectorAll(".mermaid, pre"));
    const matched = candidates.filter((el) => {
      if (el.closest(".sb-zoom-mermaid")) return true;
      if (el.classList.contains("mermaid")) return true;
      if (el.tagName === "PRE" && normSources.length) {
        const text = norm(el.textContent);
        return Boolean(text && normSources.includes(text));
      }
      return false;
    });

    matched.forEach((el, idx) => {
      const existing = el.closest(".sb-zoom-mermaid");
      if (existing) {
        existing.dataset.sbZoomIdx = String(idx);
        return;
      }
      const frame = makeFrame(el, "sb-zoom-mermaid", "Enlarge diagram", (trigger) => {
        const storedIdx = Number(frame.dataset.sbZoomIdx);
        const currentEl = frame.querySelector(".mermaid");
        const src =
          sources[storedIdx] ||
          (currentEl && currentEl.tagName === "PRE" ? currentEl.textContent : "");
        if (!src) return;
        openModal({
          title: nearestHeading(frame) || "Diagram",
          trigger,
          kind: "mermaid",
          mermaidSource: src,
        });
      });
      frame.dataset.sbZoomIdx = String(idx);
    });
  }

  let activeObserver = null;

  function observeMermaid(article) {
    if (activeObserver) {
      activeObserver.disconnect();
      activeObserver = null;
    }
    if (typeof MutationObserver === "undefined") return;
    activeObserver = new MutationObserver((mutations) => {
      for (const m of mutations) {
        for (const node of m.addedNodes) {
          if (node.nodeType !== 1 || (node.classList && node.classList.contains("sb-zoom-mermaid"))) continue;
          if (
            (node.matches && node.matches(".mermaid") && !node.closest(".sb-zoom-mermaid")) ||
            (node.querySelector && node.querySelector(".mermaid"))
          ) {
            attachMermaid(article);
            return;
          }
        }
      }
    });
    activeObserver.observe(article, { childList: true, subtree: true });
  }

  function maybeWrapImage(img) {
    if (img.closest(".sb-zoom-frame, a") || img.hasAttribute("data-no-zoom")) return;
    if (img.classList.contains("twemoji") || img.classList.contains("emojione")) return;
    const rect = img.getBoundingClientRect();
    const w = Math.max(img.naturalWidth || 0, rect.width || 0);
    if (w < MIN_IMG_SIZE) return;
    makeFrame(img, "sb-zoom-image", "Enlarge image", (trigger) => {
      const src = img.currentSrc || img.src;
      if (!src) return;
      openModal({
        title: img.alt || nearestHeading(img) || "Image",
        trigger,
        kind: "image",
        imgSrc: src,
        imgAlt: img.alt,
      });
    });
  }

  function attachImages(article) {
    const imgs = article.querySelectorAll("img");
    imgs.forEach((img) => {
      if (img.complete) {
        maybeWrapImage(img);
      } else {
        img.addEventListener("load", () => maybeWrapImage(img), { once: true });
      }
    });
  }

  function init() {
    const article = document.querySelector("article.md-content__inner, article");
    if (!article) return;
    attachMermaid(article);
    observeMermaid(article);
    attachImages(article);
  }

  if (typeof window.document$ !== "undefined" && typeof window.document$.subscribe === "function") {
    window.document$.subscribe(() => {
      closeModal();
      init();
    });
  } else if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
