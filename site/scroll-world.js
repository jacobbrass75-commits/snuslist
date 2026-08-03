/*
 * Snus Supply's DOM-scene adaptation of oso95/scroll-world.
 * The original toolkit is MIT licensed; see ./THIRD_PARTY_NOTICES.md.
 */
(function () {
  "use strict";

  function mountScrollWorld(container, config) {
    const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const coarsePointer = window.matchMedia("(hover: none) and (pointer: coarse)").matches;
    const mobileQuery = window.matchMedia("(max-width: 860px)");
    const isMobile = () => coarsePointer || mobileQuery.matches;
    const sections = config.sections || [];
    const connectors = config.connectors || [];
    const connectorMobile = config.connectorsMobile || [];
    const sceneWeight = config.sceneScroll || 1.55;
    const connectorWeight = config.connectorScroll || 0.8;
    const crossfade = config.crossfade == null ? 0.2 : config.crossfade;

    if (!sections.length) return;
    if (reducedMotion) {
      container.dataset.motion = "reduced";
      return;
    }

    container.classList.add("sw-root");

    const segments = [];
    sections.forEach((section, index) => {
      const scene = {
        kind: "scene",
        sectionIndex: index,
        clip: section.clip,
        clipMobile: section.clipMobile,
        weight: section.scroll || sceneWeight,
        linger: section.linger || 0,
        accent: section.accent,
        art: section.art
      };
      segments.push(scene);
      section._segment = scene;

      if (index < sections.length - 1 && connectors[index]) {
        segments.push({
          kind: "connector",
          sectionIndex: index,
          clip: connectors[index],
          clipMobile: connectorMobile[index],
          weight: connectorWeight,
          accent: sections[index + 1].accent,
          art: sections[index + 1].art
        });
      }
    });

    const sky = element("div", "sw-sky");
    sky.innerHTML = '<div class="sw-sky__grid"></div><div class="sw-sky__glow"></div><div class="sw-grain"></div>';
    const progress = element("div", "sw-progress");
    const progressFill = element("span");
    progress.appendChild(progressFill);

    const topbar = element("header", "sw-topbar");
    const brand = element("a", "sw-brand");
    brand.href = config.brand?.href || "#world";
    brand.setAttribute("aria-label", "Snus Supply home");
    brand.innerHTML = '<span class="sw-brand__stamp" aria-hidden="true">SS<br><i>CO</i></span><span class="sw-brand__words"><strong>Snus Supply</strong><small>The Snus List</small></span>';
    topbar.appendChild(brand);

    const nav = element("nav", "sw-nav");
    nav.setAttribute("aria-label", "Story sections");
    topbar.appendChild(nav);

    const topActions = element("div", "sw-top-actions");
    topActions.innerHTML = '<button class="sw-bag" type="button" data-open-route hidden disabled><span>CART</span><b data-route-badge>0</b></button>';
    const joinButton = element("button", "sw-topcta");
    joinButton.type = "button";
    joinButton.dataset.openList = "";
    joinButton.textContent = config.cta?.label || "Join the List";
    topActions.appendChild(joinButton);
    topbar.appendChild(topActions);

    const stage = element("div", "sw-stage");
    const copyLayer = element("div", "sw-copylayer");
    const route = element("div", "sw-route");
    route.setAttribute("aria-label", "Journey progress");
    const hint = element("div", "sw-hint");
    hint.innerHTML = '<span>SCROLL THE SUPPLY RUN</span><i aria-hidden="true"></i>';
    const track = element("div", "sw-track");

    [sky, progress, topbar, stage, copyLayer, route, hint, track].forEach((node) => container.appendChild(node));
    container.querySelector(".sw-static-fallback")?.remove();

    segments.forEach((segment) => {
      const scene = element("div", "sw-scene");
      scene.style.setProperty("--scene-accent", segment.accent || "#c8d58a");
      const art = buildArt(segment.art || { type: "origin" });
      scene.appendChild(art);
      stage.appendChild(scene);

      segment.element = scene;
      segment.artElement = art;
      segment.video = null;
      segment.loading = false;
      segment.ready = false;
      segment.current = 0;
      segment.target = 0;
      segment.visible = false;
    });

    const copies = [];
    const dots = [];
    sections.forEach((section, index) => {
      const article = element("article", "sw-copy");
      if (section.id) article.dataset.section = section.id;
      article.style.setProperty("--scene-accent", section.accent || "#c8d58a");
      const titleTag = index === 0 ? "h1" : "h2";
      article.innerHTML =
        `<div class="sw-copy__meta"><span>${pad(index + 1)} / ${pad(sections.length)}</span><i></i><span>${escapeHtml(section.label || "")}</span></div>` +
        (section.eyebrow ? `<p class="sw-copy__eyebrow">${escapeHtml(section.eyebrow)}</p>` : "") +
        (section.title ? `<${titleTag} class="sw-copy__title">${escapeHtml(section.title)}</${titleTag}>` : "") +
        (section.body ? `<p class="sw-copy__body">${escapeHtml(section.body)}</p>` : "") +
        (section.tags?.length ? `<ul class="sw-copy__tags">${section.tags.map((tag) => `<li>${escapeHtml(tag)}</li>`).join("")}</ul>` : "") +
        (section.cta ? `<div class="sw-copy__cta">${ctaMarkup(section.cta)}</div>` : "");
      copyLayer.appendChild(article);
      article.inert = index !== 0;
      article.setAttribute("aria-hidden", index === 0 ? "false" : "true");
      copies.push(article);

      const dot = element("button", "sw-route__dot");
      dot.type = "button";
      dot.setAttribute("aria-label", `Go to ${section.label}`);
      dot.style.setProperty("--scene-accent", section.accent || "#c8d58a");
      dot.innerHTML = `<span>${pad(index + 1)}</span><i></i><em>${escapeHtml(section.label || "")}</em>`;
      dot.addEventListener("click", () => jumpTo(index, true));
      route.appendChild(dot);
      dots.push(dot);

      const navButton = element(section.navTarget ? "a" : "button", "sw-nav__item");
      if (section.navTarget) navButton.href = section.navTarget;
      else navButton.type = "button";
      navButton.textContent = section.navLabel || section.label || "";
      if (!section.navTarget) navButton.addEventListener("click", () => jumpTo(index, true));
      nav.appendChild(navButton);
    });

    const clamp = (value, min = 0, max = 1) => Math.min(max, Math.max(min, value));
    const smooth = (value) => {
      const x = clamp(value);
      return x * x * (3 - 2 * x);
    };
    const lingerEase = (value, amount) => {
      const center = value - 0.5;
      return (1 - amount) * value + amount * (4 * center * center * center + 0.5);
    };

    let viewportHeight = window.innerHeight;
    let totalWeight = 0;
    let activeIndex = -1;
    let ticking = false;
    let layoutWidth = window.innerWidth;
    let userReady = false;
    let pendingFocusIndex = null;

    function layout() {
      viewportHeight = window.innerHeight;
      layoutWidth = window.innerWidth;
      let offset = 0;
      segments.forEach((segment) => {
        segment.start = offset * viewportHeight;
        offset += segment.weight;
        segment.end = offset * viewportHeight;
      });
      totalWeight = offset;
      track.style.height = `${totalWeight * viewportHeight + viewportHeight}px`;
      read();
    }

    function jumpTo(index, moveFocus = false) {
      const segment = sections[index]._segment;
      if (moveFocus) {
        pendingFocusIndex = index;
        copies[index].inert = false;
      }
      window.scrollTo({
        top: segment.start + (segment.end - segment.start) * 0.48,
        behavior: reducedMotion ? "auto" : "smooth"
      });
      if (moveFocus) requestAnimationFrame(read);
    }

    function loadClip(segment) {
      if (reducedMotion || segment.loading || !segment.clip) return;
      segment.loading = true;
      const url = isMobile() && segment.clipMobile ? segment.clipMobile : segment.clip;

      fetch(url)
        .then((response) => (response.ok ? response.blob() : Promise.reject(new Error("clip unavailable"))))
        .then((blob) => {
          const video = document.createElement("video");
          video.className = "sw-scene__video";
          video.muted = true;
          video.playsInline = true;
          video.preload = "auto";
          video.setAttribute("muted", "");
          video.setAttribute("playsinline", "");
          video.src = URL.createObjectURL(blob);
          video.addEventListener("loadedmetadata", () => {
            segment.ready = true;
            read();
            startVideoLoop();
          });
          video.addEventListener("seeked", () => sceneHasVideo(segment), { once: true });
          video.addEventListener("loadeddata", () => {
            video.pause();
            if (userReady) primeVideo(video);
          });
          segment.element.appendChild(video);
          segment.video = video;
        })
        .catch(() => {
          segment.loading = false;
        });
    }

    function sceneHasVideo(segment) {
      segment.element.classList.add("has-video");
    }

    function read() {
      const y = window.scrollY || window.pageYOffset;
      const fade = Math.max(crossfade * viewportHeight, 80);
      const storyEnd = container.offsetTop + container.offsetHeight;
      const pastStory = y >= storyEnd - 1;
      let currentSegment = 0;

      container.classList.toggle("is-past", pastStory);

      for (let index = 0; index < segments.length; index += 1) {
        if (y >= segments[index].start) currentSegment = index;
      }

      segments.forEach((segment, index) => {
        if (y > segment.start - viewportHeight * 1.5 && y < segment.end + viewportHeight * 1.5) loadClip(segment);
        const local = clamp((y - segment.start) / (segment.end - segment.start));
        segment.target = segment.linger ? lingerEase(local, segment.linger) : local;

        let distance = 0;
        if (y < segment.start) distance = segment.start - y;
        if (y > segment.end) distance = y - segment.end;
        const opacity = smooth(1 - distance / fade);
        segment.element.style.opacity = opacity;
        segment.element.style.zIndex = index === currentSegment ? "120" : String(100 + Math.round(opacity * 10));
        segment.element.style.setProperty("--p", local.toFixed(4));
        segment.visible = opacity > 0.001;

        if (!segment.ready) {
          const zoom = reducedMotion ? 1 : 0.96 + local * 0.18;
          const drift = reducedMotion ? 0 : (0.5 - local) * 2.4;
          const rotate = reducedMotion ? 0 : (local - 0.5) * 0.7;
          segment.artElement.style.transform = `translate3d(${isMobile() ? 0 : 5}vw, ${drift}vh, 0) scale(${zoom}) rotate(${rotate}deg)`;
        }
      });

      const copyOpacities = [];
      sections.forEach((section, index) => {
        const segment = section._segment;
        const position = clamp((y - segment.start) / (segment.end - segment.start));
        const before = y < segment.start;
        const after = y > segment.end;
        let opacity;

        if (index === 0) opacity = after ? 0 : smooth(1 - position / 0.7);
        else if (index === sections.length - 1) opacity = before ? 0 : smooth(position / 0.38);
        else opacity = before || after ? 0 : smooth(1 - Math.abs(position - 0.5) / 0.5);

        copies[index].style.opacity = opacity;
        copyOpacities[index] = opacity;
        copies[index].style.transform = reducedMotion ? "none" : `translateY(${(0.5 - position) * 3.2}vh)`;
        copies[index].style.pointerEvents = opacity > 0.55 ? "auto" : "none";
        copies[index].setAttribute("aria-hidden", opacity > 0.05 ? "false" : "true");
      });

      const segment = segments[currentSegment];
      const nextIndex = segment.kind === "scene"
        ? segment.sectionIndex
        : ((y - segment.start) / (segment.end - segment.start) > 0.5 ? segment.sectionIndex + 1 : segment.sectionIndex);
      const nearest = clamp(nextIndex, 0, sections.length - 1);

      if (pendingFocusIndex === nearest && copyOpacities[nearest] > 0.55) {
        const heading = copies[nearest]?.querySelector("h1, h2");
        if (heading) {
          copies[nearest].inert = false;
          heading.tabIndex = -1;
          heading.focus({ preventScroll: true });
        }
        pendingFocusIndex = null;
      }

      const activeElement = document.activeElement;
      const focusedCopy = copies.find((copy) => copy.contains(activeElement));
      if (pastStory && container.contains(activeElement)) {
        const shopHeading = document.getElementById("shop-title");
        if (shopHeading) {
          shopHeading.tabIndex = -1;
          shopHeading.focus({ preventScroll: true });
        }
      } else if (focusedCopy && copyOpacities[copies.indexOf(focusedCopy)] <= 0.55) {
        const visibleIndex = copyOpacities.reduce(
          (best, opacity, index) => opacity > copyOpacities[best] ? index : best,
          0
        );
        const heading = copyOpacities[visibleIndex] > 0.55
          ? copies[visibleIndex]?.querySelector("h1, h2")
          : null;
        if (heading) {
          copies[visibleIndex].inert = false;
          heading.tabIndex = -1;
          heading.focus({ preventScroll: true });
        } else {
          dots[nearest]?.focus({ preventScroll: true });
        }
      }
      copies.forEach((copy, index) => { copy.inert = copyOpacities[index] <= 0.55; });
      container.inert = pastStory;
      container.setAttribute("aria-hidden", pastStory ? "true" : "false");

      if (nearest !== activeIndex) {
        activeIndex = nearest;
        dots.forEach((dot, index) => {
          const current = index === nearest;
          dot.classList.toggle("is-active", current);
          if (current) dot.setAttribute("aria-current", "step");
          else dot.removeAttribute("aria-current");
        });
        nav.querySelectorAll(".sw-nav__item").forEach((item, index) => {
          const current = index === nearest;
          item.classList.toggle("is-active", current);
          if (current) item.setAttribute("aria-current", "page");
          else item.removeAttribute("aria-current");
        });
        container.style.setProperty("--sw-accent", sections[nearest].accent || "#c8d58a");
      }

      progressFill.style.transform = `scaleX(${clamp(y / (totalWeight * viewportHeight))})`;
      hint.style.opacity = String(clamp(1 - y / (0.52 * viewportHeight)));
      startVideoLoop();
      ticking = false;
    }

    let videoLoopRunning = false;

    function startVideoLoop() {
      if (videoLoopRunning || reducedMotion || document.hidden) return;
      if (!segments.some((segment) => segment.ready && segment.video && Math.abs(segment.current - segment.target) >= 0.002)) return;
      videoLoopRunning = true;
      requestAnimationFrame(animateVideos);
    }

    function animateVideos() {
      if (document.hidden) {
        videoLoopRunning = false;
        return;
      }
      const threshold = isMobile() ? 0.025 : 0.009;
      let needsAnotherFrame = false;
      segments.forEach((segment) => {
        if (!segment.ready || !segment.video || segment.video.seeking) return;
        if (!segment.visible && Math.abs(segment.current - segment.target) < 0.002) return;
        segment.current += (segment.target - segment.current) * (reducedMotion ? 1 : 0.18);
        if (Math.abs(segment.current - segment.target) >= 0.002) needsAnotherFrame = true;
        const targetTime = clamp(segment.current, 0, 0.999) * (segment.video.duration || 1);
        if (Math.abs(segment.video.currentTime - targetTime) > threshold) {
          try { segment.video.currentTime = targetTime; } catch (_) { /* no-op */ }
        }
      });
      videoLoopRunning = needsAnotherFrame;
      if (needsAnotherFrame) requestAnimationFrame(animateVideos);
    }

    function primeVideo(video) {
      if (!isMobile() || !video) return;
      try {
        const promise = video.play();
        if (promise?.then) promise.then(() => video.pause()).catch(() => {});
      } catch (_) { /* no-op */ }
    }

    function onFirstGesture() {
      if (userReady) return;
      userReady = true;
      segments.forEach((segment) => primeVideo(segment.video));
    }

    function onResize() {
      if (coarsePointer && window.innerWidth === layoutWidth) return;
      layout();
    }

    window.addEventListener("pointerdown", onFirstGesture, { once: true, passive: true });
    window.addEventListener("touchstart", onFirstGesture, { once: true, passive: true });
    window.addEventListener("scroll", () => {
      if (!ticking) {
        ticking = true;
        requestAnimationFrame(read);
      }
    }, { passive: true });
    window.addEventListener("resize", onResize);
    window.addEventListener("orientationchange", layout);
    window.addEventListener("load", layout);

    layout();

    return { jumpTo, sections };
  }

  function buildArt(art) {
    const wrapper = element("div", `sw-art sw-art--${art.type || "origin"}`);
    wrapper.setAttribute("aria-hidden", "true");
    wrapper.innerHTML = ART_TEMPLATES[art.type] || ART_TEMPLATES.origin;
    return wrapper;
  }

  const PRODUCT_TINS = {
    "HELWIT MINT": "./product-reference/helwit-mint.webp",
    "XQS TROPICAL": "./product-reference/xqs-tropical.webp",
    "GLITCH CHERRY COLA": "./product-reference/glitch-cherry-cola.webp",
    "DUNC ICE": "./product-reference/dunc-ice.webp",
    "77 WATERMELON": "./product-reference/77-watermelon.webp"
  };

  function tin(label, number, tone, detail, priority = false) {
    const source = PRODUCT_TINS[label];
    if (source) return `<div class="tin tin--photo tin--${tone}"><img src="${source}" alt="" width="560" height="560" loading="${priority ? "eager" : "lazy"}" decoding="async"${priority ? ' fetchpriority="high"' : ""}></div>`;
    return `<div class="tin tin--${tone}"><div class="tin__rim"></div><div class="tin__face"><small>SUPPLY / ${number}</small><strong>${label}</strong><span>${detail}</span></div></div>`;
  }

  const ART_TEMPLATES = {
    origin: `
      <div class="scene-chip">RARE FINDS · BOULDER ROUTES</div>
      <div class="sun-disc"></div>
      <div class="mountain mountain--one"></div><div class="mountain mountain--two"></div><div class="mountain mountain--three"></div>
      <div class="fjord"></div><div class="pier"></div>
      <div class="cargo-crate"><i></i><span>SOURCE<br>→ BOULDER</span></div>
      <div class="route-arc"><i></i><b></b></div>
      ${tin("HELWIT MINT", "HLW1030", "mint", "3.5 MG / POUCH", true)}
      <div class="manifest-card"><small>BOULDER DROP 001</small><strong>Rare Nordic finds.<br>Close-to-home routes.</strong></div>
    `,
    vault: `
      <div class="scene-chip">THE SNUS LIST · 100 PEOPLE MAX</div>
      <div class="vault-shell"><div class="vault-grid"></div><div class="vault-light vault-light--one"></div><div class="vault-light vault-light--two"></div></div>
      <div class="display-shelf display-shelf--top"></div><div class="display-shelf display-shelf--bottom"></div>
      <div class="vault-tins">
        ${tin("HELWIT MINT", "HLW1030", "mint", "3.5 MG / POUCH")}
        ${tin("XQS TROPICAL", "3082", "citrus", "8 MG / POUCH")}
        ${tin("GLITCH CHERRY COLA", "961060", "coffee", "12.8 MG / POUCH")}
        ${tin("DUNC ICE", "DC1011", "ice", "4 MG / POUCH")}
      </div>
      <div class="list-card"><span>PRIVATE CLUB</span><strong>100</strong><small>PEOPLE · HARD CAP</small></div>
    `,
    finder: `
      <div class="scene-chip">FIND YOUR LANE</div>
      <div class="flavor-board">
        <div class="flavor-tile flavor-tile--mint"><span>01</span><strong>MINT</strong><small>CRISP / DRY</small></div>
        <div class="flavor-tile flavor-tile--citrus"><span>02</span><strong>CITRUS</strong><small>BRIGHT / CLEAN</small></div>
        <div class="flavor-tile flavor-tile--botanical"><span>03</span><strong>BOTANICAL</strong><small>GREEN / HERBAL</small></div>
        <div class="flavor-tile flavor-tile--coffee"><span>04</span><strong>COFFEE</strong><small>ROAST / SPICE</small></div>
      </div>
      <div class="selector-dial"><i></i><span>YOUR<br>LANE</span></div>
      ${tin("77 WATERMELON", "773020", "cream", "10.4 MG / POUCH")}
      <div class="spec-card"><small>COLLECTION</small><strong>WISHLIST</strong><small>TODAY</small><strong>NOT AVAILABLE</strong></div>
    `,
    route: `
      <div class="scene-chip">BOULDER DELIVERY ONLY · COLORADO LANDMARKS</div>
      <div class="map-plate">
        <div class="co-flag" aria-hidden="true"><i></i></div>
        <div class="map-grid"></div>
        <div class="front-range" aria-hidden="true"><i></i><i></i><i></i><i></i></div>
        <svg class="boulder-loop" viewBox="0 0 1000 600" aria-hidden="true"><path d="M650 332 C690 292 776 292 820 336 C860 378 828 438 764 450 C697 462 635 420 650 332 Z" /></svg>
        <div class="map-pin map-pin--boulder service-area"><i></i><span>BOULDER<small>PLANNED SERVICE AREA</small></span></div>
        <div class="map-pin map-pin--eldora map-pin--landmark"><i></i><span>ELDORA<small>LANDMARK ONLY</small></span></div>
        <div class="map-pin map-pin--vail map-pin--landmark"><i></i><span>VAIL<small>LANDMARK ONLY</small></span></div>
        <div class="map-key"><span><i></i>Planned service area</span><span><i></i>Colorado landmark · no delivery</span></div>
        <span class="map-label">COLORADO</span>
      </div>
      <div class="delivery-van"><div class="van-top"></div><div class="van-body"><b>BOULDER / LOCAL</b></div><i></i><i></i></div>
      <div class="handoff-card"><small>PLANNED BOULDER AREA</small><strong>ATTENDED DELIVERY.<br>ID AT THE DOOR.</strong><span>ELDORA + VAIL · LANDMARKS, NOT ROUTES</span></div>
    `,
    bogo: `
      <div class="scene-chip">THE HOUSE PAIR · PREVIEW OFFER</div>
      <div class="offer-ticket"><small>DROP 001 / TEST OFFER</small><strong>PAIR<br>THE<br>NORTH.</strong><span>FIXED-PRICE BUNDLE PREVIEW</span></div>
      <div class="sleeve sleeve--one"><i></i>${tin("HELWIT MINT", "HLW1030", "mint", "3.5 MG / POUCH")}${tin("XQS TROPICAL", "3082", "citrus", "8 MG / POUCH")}</div>
      <div class="sleeve sleeve--two"><i></i>${tin("GLITCH CHERRY COLA", "961060", "coffee", "12.8 MG / POUCH")}${tin("DUNC ICE", "DC1011", "ice", "4 MG / POUCH")}</div>
      <div class="legal-tag"><span>PROMO STATUS</span><strong>PREVIEW</strong><small>NO LIVE OFFER</small></div>
    `,
    monthly: `
      <div class="scene-chip">MONTHLY NORTHBOUND</div>
      <div class="parcel"><div class="parcel__lid"><span>SNUS SUPPLY</span><small>PACKED FOR THE LIST</small></div><div class="parcel__base"></div></div>
      <div class="parcel-tins">
        ${tin("HELWIT MINT", "HLW1030", "mint", "3.5 MG")}${tin("XQS TROPICAL", "3082", "citrus", "8 MG")}${tin("GLITCH CHERRY COLA", "961060", "coffee", "12.8 MG")}
      </div>
      <div class="calendar-card"><small>ROUTE DATE</small><strong>AFTER<br>ADDRESS<br>CHECK</strong><span>MANAGE · CANCEL</span></div>
      <div class="final-stamp"><span>SS</span><i>CO</i><small>FOUNDING LIST</small></div>
    `
  };

  function element(tag, className) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    return node;
  }

  function escapeHtml(value) {
    return String(value).replace(/[&<>"']/g, (character) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#039;"
    })[character]);
  }

  function pad(value) {
    return String(value).padStart(2, "0");
  }

  function ctaMarkup(cta) {
    let markup = "";
    if (cta.primary) {
      markup += `<a class="sw-btn sw-btn--primary" href="${escapeHtml(cta.primary.href || "#")}"${cta.primary.action ? ` data-${escapeHtml(cta.primary.action)}` : ""}>${escapeHtml(cta.primary.label)}</a>`;
    }
    if (cta.secondary) {
      markup += `<a class="sw-btn sw-btn--ghost" href="${escapeHtml(cta.secondary.href || "#")}"${cta.secondary.action ? ` data-${escapeHtml(cta.secondary.action)}` : ""}>${escapeHtml(cta.secondary.label)}</a>`;
    }
    return markup;
  }

  window.mountScrollWorld = mountScrollWorld;
})();
