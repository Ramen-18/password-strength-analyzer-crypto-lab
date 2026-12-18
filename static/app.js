/* Frontend logic for Password Strength Analyzer & Cryptography Lab */

(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);

  const state = {
    debounceTimer: null,
    genMode: "random",
    lastGenerated: "",
    requestSeq: 0,
    toastTimer: null,
  };

  // --- Utilities ---
  function showToast(message) {
    const el = $("toast");
    el.textContent = message;
    el.classList.remove("hidden");
    clearTimeout(state.toastTimer);
    state.toastTimer = setTimeout(() => el.classList.add("hidden"), 2600);
  }

  async function copyText(text, label = "Copied to clipboard!") {
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      showToast(label);
    } catch {
      const tmp = document.createElement("textarea");
      tmp.value = text;
      document.body.appendChild(tmp);
      tmp.select();
      document.execCommand("copy");
      tmp.remove();
      showToast(label);
    }
  }

  function escapeHtml(str) {
    return String(str)
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");
  }

  function badgeClassForRating(rating) {
    const key = String(rating || "").toLowerCase().replace(/\s+/g, "-");
    return ["very-weak", "weak", "fair", "strong", "very-strong"].includes(key) ? key : "";
  }

  function getCurrentUser() {
    return ($("username-input").value || "demo_user").trim() || "demo_user";
  }

  // --- Tab Navigation ---
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.dataset.tab;
      document.querySelectorAll(".tab-btn").forEach((b) => {
        const active = b === btn;
        b.classList.toggle("active", active);
        b.setAttribute("aria-selected", String(active));
      });
      document.querySelectorAll(".tab-panel").forEach((panel) => {
        panel.classList.toggle("active", panel.id === `tab-${target}`);
      });

      if (target === "vault") {
        $("vault-user-filter").value = getCurrentUser();
        loadVaultHistory(getCurrentUser());
      }
      if (target === "generator" && !state.lastGenerated) {
        generateNow();
      }
    });
  });

  // --- Analyzer API & Rendering ---
  async function analyzeNow(includeSuggestions = true) {
    const password = $("password-input").value;
    const username = getCurrentUser();
    const seq = ++state.requestSeq;

    $("save-to-vault").disabled = password.length === 0;

    try {
      const resp = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          password,
          username,
          check_db: true,
          include_suggestions: includeSuggestions,
          include_crypto: true,
        }),
      });
      if (!resp.ok) throw new Error("Analysis request failed");
      const data = await resp.json();
      if (seq !== state.requestSeq) return; // ignore stale responses

      renderAnalysis(data.analysis, data.reuse_match);
      if (data.alternatives) renderAlternatives(data.alternatives);
      if (data.crypto) renderCryptoDemo(data.crypto, password);
    } catch (err) {
      console.error(err);
      showToast("Could not reach local analyzer API.");
    }
  }

  function scheduleAnalysis() {
    clearTimeout(state.debounceTimer);
    state.debounceTimer = setTimeout(() => analyzeNow(true), 220);
  }

  function renderAnalysis(a, reuseMatch) {
    const fill = $("meter-fill");
    const badge = $("score-badge");
    const key = a.rating_key || "empty";

    fill.style.width = `${a.score}%`;
    fill.className = `meter-fill ${key}`;
    badge.className = `score-badge ${key}`;
    $("rating-text").textContent = a.rating;
    $("score-value").textContent = `${a.score} / 100`;

    // Metrics
    $("metric-entropy").innerHTML = `${a.effective_entropy_bits.toFixed(1)} <small>bits</small>`;
    $("metric-pool-sub").textContent = `Raw pool: ${a.pool_entropy_bits.toFixed(1)} bits (alphabet ${a.pool_size})`;
    $("metric-shannon").innerHTML = `${a.shannon_entropy_total.toFixed(1)} <small>bits</small>`;
    $("metric-shannon-sub").textContent = `${a.shannon_entropy_per_char.toFixed(2)} bits / char`;
    $("metric-length").innerHTML = `${a.length} <small>chars</small>`;
    $("metric-length-sub").textContent = a.length >= 16 ? "Excellent length!" : a.length >= 12 ? "Meets recommendation" : "Recommended: 12–16+";
    const pct = Math.round((a.unique_ratio || 0) * 100);
    $("metric-unique").textContent = `${pct}%`;
    $("metric-unique-sub").textContent = `${a.unique_chars} unique of ${a.length} chars`;

    // Reuse Banner
    const reuseBanner = $("reuse-banner");
    if (a.reused && reuseMatch) {
      const ts = reuseMatch.matched_at.slice(0, 19).replace("T", " ");
      reuseBanner.className = "alert-banner danger";
      reuseBanner.textContent = `⚠ Reused Password Detected — matches a previous password for "${getCurrentUser()}" saved on ${ts} UTC.`;
    } else {
      reuseBanner.classList.add("hidden");
    }

    // Warnings
    const warnCard = $("warnings-card");
    const warnList = $("warnings-list");
    if (a.warnings && a.warnings.length > 0) {
      warnCard.classList.remove("hidden");
      warnList.innerHTML = a.warnings.map((w) => `<li>${escapeHtml(w)}</li>`).join("");
    } else {
      warnCard.classList.add("hidden");
      warnList.innerHTML = "";
    }

    // Checklist
    const checklist = $("checklist");
    if (!a.checks || a.checks.length === 0) {
      checklist.innerHTML = `<li class="checklist-empty muted">Type a password above to run all complexity and uniqueness checks.</li>`;
    } else {
      checklist.innerHTML = a.checks
        .map(
          (c) => `
          <li class="${c.passed ? "pass" : "fail"}">
            <span class="check-left">
              <span class="check-dot">${c.passed ? "✓" : "✕"}</span>
              <span>${escapeHtml(c.label)}</span>
            </span>
            <span class="check-detail">${escapeHtml(c.detail)}</span>
          </li>`
        )
        .join("");
    }

    // Composition bars
    const total = Math.max(a.length, 1);
    const map = [
      ["lower", a.counts.lowercase],
      ["upper", a.counts.uppercase],
      ["digits", a.counts.digits],
      ["symbols", a.counts.symbols],
      ["unicode", a.counts.unicode],
    ];
    map.forEach(([k, val]) => {
      $(`cnt-${k}`).textContent = String(val);
      $(`bar-${k}`).style.width = a.empty ? "0%" : `${Math.round((val / total) * 100)}%`;
    });

    // Suggestions
    $("suggestions-list").innerHTML = (a.suggestions || [])
      .map((s) => `<li>${escapeHtml(s)}</li>`)
      .join("");

    // Crack times
    const crackGrid = $("crack-grid");
    if (!a.crack_times || a.crack_times.length === 0) {
      crackGrid.innerHTML = `<p class="muted">Enter a password to see crack-time estimates across attacker models.</p>`;
    } else {
      crackGrid.innerHTML = a.crack_times
        .map(
          (ct) => `
          <div class="crack-item">
            <div class="scenario">${escapeHtml(ct.scenario)}</div>
            <div class="time">${escapeHtml(ct.duration)}</div>
            <div class="desc">${escapeHtml(ct.rate)} · ${escapeHtml(ct.description)}</div>
          </div>`
        )
        .join("");
    }
  }

  function renderAlternatives(items) {
    const grid = $("alternatives-grid");
    grid.innerHTML = items
      .map(
        (item, idx) => `
        <div class="alt-item">
          <div class="alt-top">
            <span>${escapeHtml(item.type)}</span>
            <span class="badge ${badgeClassForRating(item.rating)}">${escapeHtml(item.score)} · ${escapeHtml(item.entropy_bits)}b</span>
          </div>
          <code class="alt-pw">${escapeHtml(item.password)}</code>
          <div class="alt-actions">
            <button type="button" class="btn btn-secondary btn-sm alt-copy" data-idx="${idx}">Copy</button>
            <button type="button" class="btn btn-primary btn-sm alt-use" data-idx="${idx}">Test This</button>
          </div>
        </div>`
      )
      .join("");

    grid.querySelectorAll(".alt-copy").forEach((btn) => {
      btn.addEventListener("click", () => {
        copyText(items[Number(btn.dataset.idx)].password, "Alternative password copied!");
      });
    });
    grid.querySelectorAll(".alt-use").forEach((btn) => {
      btn.addEventListener("click", () => {
        $("password-input").value = items[Number(btn.dataset.idx)].password;
        $("password-input").type = "text";
        analyzeNow(false);
        showToast("Loaded alternative into Analyzer!");
      });
    });
  }

  function renderCryptoDemo(crypto, password) {
    if (!password) {
      $("hash-unsalted").textContent = "Enter a password in the Analyzer tab to preview...";
      $("hash-salted").textContent = "Enter a password in the Analyzer tab to preview...";
      $("hash-salt").textContent = "—";
      $("hash-scrypt").textContent = "Enter a password in the Analyzer tab to preview...";
      return;
    }
    $("hash-unsalted").textContent = crypto.unsalted_sha256;
    $("hash-salt").textContent = crypto.salted_sha256_salt;
    $("hash-salted").textContent = crypto.salted_sha256;
    $("hash-scrypt-params").textContent = crypto.scrypt_params;
    $("hash-scrypt").textContent = crypto.scrypt_hash;
  }

  // --- Analyzer Events ---
  $("password-input").addEventListener("input", scheduleAnalysis);
  $("username-input").addEventListener("input", () => {
    $("vault-user-filter").value = getCurrentUser();
    scheduleAnalysis();
    loadVaultHistory(getCurrentUser());
  });

  $("toggle-visibility").addEventListener("click", () => {
    const input = $("password-input");
    input.type = input.type === "password" ? "text" : "password";
  });

  $("copy-input").addEventListener("click", () => copyText($("password-input").value, "Password copied!"));

  $("clear-input").addEventListener("click", () => {
    $("password-input").value = "";
    analyzeNow(true);
    $("password-input").focus();
  });

  document.querySelectorAll(".chip[data-sample]").forEach((chip) => {
    chip.addEventListener("click", () => {
      $("password-input").value = chip.dataset.sample;
      $("password-input").type = "text";
      analyzeNow(true);
    });
  });

  $("refresh-alternatives").addEventListener("click", () => analyzeNow(true));
  $("resalt-btn").addEventListener("click", () => {
    if (!$("password-input").value) {
      showToast("Enter a password in the Analyzer tab first.");
      return;
    }
    analyzeNow(false);
    showToast("Generated fresh 128-bit salt and recomputed hashes!");
  });

  // --- Save to Vault ---
  $("save-to-vault").addEventListener("click", async () => {
    const password = $("password-input").value;
    const username = getCurrentUser();
    if (!password) return;

    try {
      const resp = await fetch("/api/vault/save", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ password, username }),
      });
      const data = await resp.json();
      const banner = $("reuse-banner");

      if (resp.status === 201 && data.saved) {
        banner.className = "alert-banner success";
        banner.textContent = `✓ ${data.message}`;
        showToast("Saved salted scrypt hash to history DB!");
      } else if (resp.status === 409) {
        banner.className = "alert-banner danger";
        banner.textContent = `⚠ ${data.message}`;
        showToast("Reuse blocked by history database!");
      } else {
        banner.className = "alert-banner danger";
        banner.textContent = data.error || "Could not save password.";
      }

      if (data.history) {
        renderVaultRows(data.history);
      }
      analyzeNow(false);
    } catch (err) {
      console.error(err);
      showToast("Database request failed.");
    }
  });

  // --- Vault History ---
  async function loadVaultHistory(username) {
    try {
      const resp = await fetch(`/api/vault/history?user=${encodeURIComponent(username)}`);
      if (!resp.ok) return;
      const data = await resp.json();
      renderVaultRows(data.entries || []);
    } catch (err) {
      console.error(err);
    }
  }

  function renderVaultRows(entries) {
    $("vault-count").textContent = String(entries.length);
    const tbody = $("vault-tbody");
    if (!entries.length) {
      tbody.innerHTML = `<tr><td colspan="8" class="muted center">No hashes stored yet for this user. Analyze a password and click "Save to History".</td></tr>`;
      return;
    }
    tbody.innerHTML = entries
      .map(
        (e) => `
        <tr>
          <td>#${escapeHtml(e.id)}</td>
          <td><code>${escapeHtml(e.username)}</code></td>
          <td><code>${escapeHtml(e.algorithm)} (${escapeHtml(e.params || "")})</code></td>
          <td><code>${escapeHtml(e.salt_preview || "—")}</code></td>
          <td><code>${escapeHtml(e.digest_preview || e.preview || "—")}</code></td>
          <td><span class="badge ${badgeClassForRating(e.strength_label)}">${escapeHtml(e.strength_label)} (${escapeHtml(e.strength_score)})</span></td>
          <td>${escapeHtml(e.entropy_bits)} bits</td>
          <td class="muted">${escapeHtml(String(e.created_at).slice(0, 19).replace("T", " "))}</td>
        </tr>`
      )
      .join("");
  }

  $("vault-refresh").addEventListener("click", () => {
    const user = ($("vault-user-filter").value || "demo_user").trim();
    loadVaultHistory(user);
    showToast(`Refreshed history for "${user}".`);
  });

  $("vault-clear").addEventListener("click", async () => {
    const user = ($("vault-user-filter").value || "demo_user").trim();
    if (!confirm(`Clear all stored password hashes for "${user}"?`)) return;
    try {
      const resp = await fetch(`/api/vault/clear?user=${encodeURIComponent(user)}`, { method: "DELETE" });
      if (!resp.ok) throw new Error();
      const data = await resp.json();
      showToast(`Cleared ${data.deleted_count} entries for "${user}".`);
      loadVaultHistory(user);
      if ($("password-input").value) analyzeNow(false);
    } catch {
      showToast("Could not clear history.");
    }
  });

  // --- Generator ---
  document.querySelectorAll(".mode-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.genMode = btn.dataset.mode;
      document.querySelectorAll(".mode-btn").forEach((b) => b.classList.toggle("active", b === btn));
      $("opts-random").classList.toggle("hidden", state.genMode !== "random");
      $("opts-passphrase").classList.toggle("hidden", state.genMode !== "passphrase");
      generateNow();
    });
  });

  $("opt-length").addEventListener("input", () => {
    $("opt-length-val").textContent = $("opt-length").value;
    generateNow();
  });
  $("opt-words").addEventListener("input", () => {
    $("opt-words-val").textContent = $("opt-words").value;
    generateNow();
  });
  ["opt-lower", "opt-upper", "opt-digits", "opt-symbols", "opt-no-ambig", "opt-sep", "opt-cap", "opt-pnum", "opt-psym"].forEach((id) => {
    $(id).addEventListener("change", generateNow);
  });

  async function generateNow() {
    const payload =
      state.genMode === "passphrase"
        ? {
            mode: "passphrase",
            word_count: Number($("opt-words").value),
            separator: $("opt-sep").value,
            capitalize: $("opt-cap").checked,
            include_number: $("opt-pnum").checked,
            include_symbol: $("opt-psym").checked,
          }
        : {
            mode: "random",
            length: Number($("opt-length").value),
            use_lower: $("opt-lower").checked,
            use_upper: $("opt-upper").checked,
            use_digits: $("opt-digits").checked,
            use_symbols: $("opt-symbols").checked,
            exclude_ambiguous: $("opt-no-ambig").checked,
          };

    try {
      const resp = await fetch("/api/generate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      if (!resp.ok) throw new Error();
      const data = await resp.json();
      state.lastGenerated = data.password;
      $("gen-output").textContent = data.password;
      const badge = $("gen-rating-badge");
      badge.textContent = `${data.analysis.rating} (${data.analysis.score}/100)`;
      badge.className = `badge ${badgeClassForRating(data.analysis.rating)}`;
      $("gen-entropy-text").textContent = `Effective entropy: ${data.analysis.effective_entropy_bits.toFixed(1)} bits`;
    } catch {
      showToast("Generation failed.");
    }
  }

  $("gen-btn").addEventListener("click", generateNow);
  $("gen-copy").addEventListener("click", () => copyText(state.lastGenerated, "Generated password copied!"));
  $("gen-analyze").addEventListener("click", () => {
    if (!state.lastGenerated) return;
    $("password-input").value = state.lastGenerated;
    $("password-input").type = "text";
    document.querySelector('.tab-btn[data-tab="analyzer"]').click();
    analyzeNow(true);
  });

  // --- Initial Boot ---
  loadVaultHistory(getCurrentUser());
  analyzeNow(true);
})();
