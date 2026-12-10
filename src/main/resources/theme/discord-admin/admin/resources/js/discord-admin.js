(() => {
  "use strict";

  const PANEL_ID = "discord-admin-panel";
  const DATALIST_ID = "discord-admin-groups-datalist";

  let capturedBearerToken = null;

  // Capture the Bearer token that Keycloak Admin Console sends to /admin/realms/
  const originalFetch = window.fetch.bind(window);
  window.fetch = function (input, init) {
    try {
      const url = typeof input === "string" ? input : (input && input.url) || "";
      if (url.includes("/admin/realms/")) {
        let authHeader = null;
        if (init && init.headers) {
          if (init.headers instanceof Headers) {
            authHeader = init.headers.get("Authorization") || init.headers.get("authorization");
          } else if (Array.isArray(init.headers)) {
            const found = init.headers.find(([k]) => k.toLowerCase() === "authorization");
            authHeader = found ? found[1] : null;
          } else {
            authHeader = init.headers.Authorization || init.headers.authorization || null;
          }
        } else if (input instanceof Request) {
          authHeader = input.headers.get("Authorization") || input.headers.get("authorization");
        }
        if (authHeader && authHeader.startsWith("Bearer ")) {
          capturedBearerToken = authHeader;
        }
      }
    } catch (_) {
      // Never interfere with Keycloak's own fetch calls
    }
    return originalFetch(input, init);
  };

  function getAdminBaseUrl() {
    const envEl = document.getElementById("environment");
    if (envEl) {
      try {
        const env = JSON.parse(envEl.textContent || "{}");
        if (env.adminBaseUrl) {
          return env.adminBaseUrl.replace(/\/+$/, "");
        }
      } catch (_) {
        // Fallback below
      }
    }
    return window.location.origin;
  }

  function parseDiscordSettingsRoute() {
    const hash = window.location.hash || "";
    const match = hash.match(/^#\/([^/]+)\/identity-providers\/discord\/([^/?#]+)(?:\/settings)?(?:[?#].*)?$/);
    if (!match) {
      return null;
    }
    return {
      realm: decodeURIComponent(match[1]),
      alias: decodeURIComponent(match[2]),
    };
  }

  async function apiFetch(realm, path, options = {}) {
    if (!capturedBearerToken) {
      throw new Error("Jeton d'authentification admin non encore détecté. Patientez une seconde ou rechargez.");
    }
    const baseUrl = getAdminBaseUrl();
    const url = `${baseUrl}/admin/realms/${encodeURIComponent(realm)}/discord-admin${path}`;
    const headers = Object.assign(
      {
        Authorization: capturedBearerToken,
        Accept: "application/json",
      },
      options.body ? { "Content-Type": "application/json" } : {},
      options.headers || {}
    );
    const resp = await originalFetch(url, Object.assign({}, options, { headers }));
    if (!resp.ok) {
      let detail = `HTTP ${resp.status}`;
      try {
        const errJson = await resp.json();
        if (errJson && (errJson.error || errJson.errorMessage)) {
          detail = errJson.error || errJson.errorMessage;
        }
      } catch (_) {
        // Ignore JSON parse error
      }
      throw new Error(detail);
    }
    return resp.json();
  }

  function findRawFieldContainers() {
    const allowedInput = document.querySelector(
      'input[name="config.allowedGuilds"], input[id*="allowedGuilds"]'
    );
    const mappedInput = document.querySelector(
      'input[name="config.mappedRoles"], textarea[name="config.mappedRoles"], input[id*="mappedRoles"], textarea[id*="mappedRoles"]'
    );
    const toGroup = (el) => (el ? el.closest(".pf-v5-c-form__group, .pf-v6-c-form__group") : null);
    return {
      allowedInput,
      mappedInput,
      allowedGroup: toGroup(allowedInput),
      mappedGroup: toGroup(mappedInput),
    };
  }

  function syncReactInput(input, value) {
    if (!input) return;
    const proto = input.tagName === "TEXTAREA" ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
    const setter = Object.getOwnPropertyDescriptor(proto, "value")?.set;
    if (setter) {
      setter.call(input, value);
    } else {
      input.value = value;
    }
    input.dispatchEvent(new Event("input", { bubbles: true }));
    input.dispatchEvent(new Event("change", { bubbles: true }));
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function guildInitials(name) {
    return (name || "?")
      .split(/\s+/)
      .filter(Boolean)
      .slice(0, 2)
      .map((w) => w[0].toUpperCase())
      .join("");
  }

  class DiscordAdminPanel {
    constructor(route, mountEl) {
      this.realm = route.realm;
      this.alias = route.alias;
      this.mountEl = mountEl;

      this.loading = true;
      this.saving = false;
      this.error = null;
      this.notice = null;
      this.dirty = false;
      this.showRawFields = false;

      this.hasBotToken = false;
      this.canManage = false;
      this.allowedGuilds = new Set();
      this.mappings = new Map(); // key: `${guildId}:${roleId}` -> { guildId, roleId, groupName }
      this.realmGroups = [];
      this.botGuilds = [];
      this.rolesByGuild = new Map(); // guildId -> role[]
      this.rolesLoadingGuild = null;
      this.rolesError = null;

      this.selectedGuildId = null;
      this.roleSearch = "";
      this.onlyMapped = false;
      this.newGroupName = "";
    }

    async init() {
      this.render();
      // Wait briefly if Keycloak Admin Console hasn't made its first authenticated fetch yet
      for (let i = 0; i < 20 && !capturedBearerToken; i++) {
        await new Promise((r) => setTimeout(r, 150));
      }
      await this.loadAll();
    }

    async loadAll() {
      this.loading = true;
      this.error = null;
      this.notice = null;
      this.render();

      try {
        const cfg = await apiFetch(
          this.realm,
          `/config?alias=${encodeURIComponent(this.alias)}`
        );
        this.hasBotToken = Boolean(cfg.hasBotToken);
        this.canManage = Boolean(cfg.canManage);
        this.allowedGuilds = new Set(cfg.allowedGuilds || []);
        this.mappings = new Map();
        for (const m of cfg.mappings || []) {
          this.mappings.set(`${m.guildId}:${m.roleId}`, {
            guildId: m.guildId,
            roleId: m.roleId,
            groupName: m.groupName,
          });
        }
        this.realmGroups = cfg.realmGroups || [];
        this.dirty = false;

        if (this.hasBotToken) {
          this.botGuilds = await apiFetch(
            this.realm,
            `/guilds?alias=${encodeURIComponent(this.alias)}`
          );
          if (!this.selectedGuildId) {
            const firstAllowed = this.botGuilds.find((g) => this.allowedGuilds.has(g.id));
            this.selectedGuildId = (firstAllowed || this.botGuilds[0])?.id || null;
          }
          if (this.selectedGuildId) {
            await this.loadRolesForGuild(this.selectedGuildId);
          }
        }
      } catch (err) {
        this.error = err.message || "Erreur lors du chargement de la configuration Discord.";
      } finally {
        this.loading = false;
        this.applyRawFieldsVisibility();
        this.render();
      }
    }

    async loadRolesForGuild(guildId, force = false) {
      if (!guildId || (!force && this.rolesByGuild.has(guildId))) {
        return;
      }
      this.rolesLoadingGuild = guildId;
      this.rolesError = null;
      this.render();

      try {
        const roles = await apiFetch(
          this.realm,
          `/guilds/${encodeURIComponent(guildId)}/roles?alias=${encodeURIComponent(this.alias)}`
        );
        this.rolesByGuild.set(guildId, roles);
      } catch (err) {
        this.rolesError = `Impossible de charger les rôles de ce serveur : ${err.message}`;
      } finally {
        this.rolesLoadingGuild = null;
        this.render();
      }
    }

    async saveConfig() {
      if (!this.canManage || this.saving) return;
      this.saving = true;
      this.error = null;
      this.notice = null;
      this.render();

      try {
        const payload = {
          allowedGuilds: Array.from(this.allowedGuilds),
          mappings: Array.from(this.mappings.values()),
        };
        const updated = await apiFetch(
          this.realm,
          `/config?alias=${encodeURIComponent(this.alias)}`,
          {
            method: "PUT",
            body: JSON.stringify(payload),
          }
        );
        this.dirty = false;
        this.notice = "Configuration Discord enregistrée avec succès.";

        const { allowedInput, mappedInput } = findRawFieldContainers();
        syncReactInput(allowedInput, updated.allowedGuildsRaw || "");
        syncReactInput(mappedInput, updated.mappedRolesRaw || "");
      } catch (err) {
        this.error = `Erreur lors de la sauvegarde : ${err.message}`;
      } finally {
        this.saving = false;
        this.render();
      }
    }

    async createGroup() {
      const name = this.newGroupName.trim();
      if (!name) return;
      try {
        const res = await apiFetch(this.realm, "/groups", {
          method: "POST",
          body: JSON.stringify({ name }),
        });
        if (!this.realmGroups.includes(res.name)) {
          this.realmGroups.push(res.name);
          this.realmGroups.sort((a, b) => a.localeCompare(b, undefined, { sensitivity: "base" }));
        }
        this.newGroupName = "";
        this.notice = res.created
          ? `Groupe Keycloak « ${res.name} » créé.`
          : `Le groupe « ${res.name} » existe déjà.`;
        this.render();
      } catch (err) {
        this.error = `Impossible de créer le groupe : ${err.message}`;
        this.render();
      }
    }

    applyRawFieldsVisibility() {
      const { allowedGroup, mappedGroup } = findRawFieldContainers();
      const hide = !this.showRawFields && this.hasBotToken;
      if (allowedGroup) allowedGroup.classList.toggle("da-raw-hidden", hide);
      if (mappedGroup) mappedGroup.classList.toggle("da-raw-hidden", hide);
    }

    countMappingsForGuild(guildId) {
      let count = 0;
      for (const m of this.mappings.values()) {
        if (m.guildId === guildId) count++;
      }
      return count;
    }

    getAllKnownGuilds() {
      const byId = new Map();
      for (const g of this.botGuilds) {
        byId.set(g.id, { ...g, missingFromBot: false });
      }
      for (const id of this.allowedGuilds) {
        if (!byId.has(id)) {
          byId.set(id, { id, name: `Serveur inconnu (${id})`, icon: null, missingFromBot: true });
        }
      }
      for (const m of this.mappings.values()) {
        if (!byId.has(m.guildId)) {
          byId.set(m.guildId, {
            id: m.guildId,
            name: `Serveur inconnu (${m.guildId})`,
            icon: null,
            missingFromBot: true,
          });
        }
      }
      return Array.from(byId.values());
    }

    render() {
      const allGuilds = this.getAllKnownGuilds();
      const activeRoles = this.selectedGuildId ? this.rolesByGuild.get(this.selectedGuildId) || [] : [];

      // Collect orphaned mappings for selected guild (role IDs no longer in Discord)
      const knownRoleIds = new Set(activeRoles.map((r) => r.id));
      const orphanedRoles = [];
      if (this.selectedGuildId && this.rolesByGuild.has(this.selectedGuildId)) {
        for (const m of this.mappings.values()) {
          if (m.guildId === this.selectedGuildId && !knownRoleIds.has(m.roleId)) {
            orphanedRoles.push({
              id: m.roleId,
              name: `Rôle supprimé (${m.roleId})`,
              color: null,
              managed: false,
              orphaned: true,
            });
          }
        }
      }

      const searchLower = this.roleSearch.trim().toLowerCase();
      const displayedRoles = [...orphanedRoles, ...activeRoles].filter((role) => {
        const mapped = this.mappings.has(`${this.selectedGuildId}:${role.id}`);
        if (this.onlyMapped && !mapped) return false;
        if (searchLower) {
          const groupName = (this.mappings.get(`${this.selectedGuildId}:${role.id}`)?.groupName || "").toLowerCase();
          return role.name.toLowerCase().includes(searchLower) || groupName.includes(searchLower);
        }
        return true;
      });

      this.mountEl.innerHTML = `
        <datalist id="${DATALIST_ID}">
          ${this.realmGroups.map((g) => `<option value="${escapeHtml(g)}"></option>`).join("")}
        </datalist>

        <div class="da-header">
          <div class="da-title-wrap">
            <span class="da-logo">D</span>
            <div>
              <h3 class="da-title">Configuration visuelle Discord</h3>
              <p class="da-subtitle">Serveurs autorisés &amp; synchronisation des rôles vers les groupes Keycloak</p>
            </div>
          </div>
          <div class="da-actions">
            <button type="button" class="da-btn da-btn-ghost da-btn-sm" data-action="toggle-raw">
              ${this.showRawFields ? "Masquer champs bruts" : "Champs bruts"}
            </button>
            <button type="button" class="da-btn da-btn-sm" data-action="reload" ${this.loading ? "disabled" : ""}>
              Actualiser
            </button>
            <button type="button" class="da-btn da-btn-primary" data-action="save" ${
              !this.canManage || this.saving || !this.dirty ? "disabled" : ""
            }>
              ${this.saving ? "Enregistrement..." : this.dirty ? "Enregistrer *" : "Enregistré"}
            </button>
          </div>
        </div>

        ${this.error ? `<div class="da-alert da-alert-error">${escapeHtml(this.error)}</div>` : ""}
        ${this.notice ? `<div class="da-alert da-alert-success">${escapeHtml(this.notice)}</div>` : ""}

        ${
          this.loading
            ? `<div class="da-empty">Chargement des serveurs Discord...</div>`
            : !this.hasBotToken
              ? `<div class="da-alert da-alert-warn">
                   Renseigne d'abord ton <strong>Bot Token</strong> dans le champ ci-dessous et sauvegarde l'IdP Discord,
                   puis clique sur <strong>Actualiser</strong> pour charger tes serveurs et rôles automatiquement.
                 </div>`
              : `
          <div class="da-section">
            <h4 class="da-section-title">
              Serveurs autorisés
              <span class="da-badge da-badge-accent">${this.allowedGuilds.size} activé(s)</span>
            </h4>
            ${
              allGuilds.length === 0
                ? `<div class="da-empty">Le bot n'est présent sur aucun serveur Discord.</div>`
                : `<div class="da-guilds-grid">
                    ${allGuilds
                      .map((g) => {
                        const allowed = this.allowedGuilds.has(g.id);
                        return `
                          <label class="da-guild-card ${allowed ? "is-allowed" : ""}">
                            <div class="da-guild-info">
                              ${
                                g.icon
                                  ? `<img class="da-guild-icon" src="${escapeHtml(g.icon)}" alt="">`
                                  : `<span class="da-guild-icon">${escapeHtml(guildInitials(g.name))}</span>`
                              }
                              <div class="da-guild-meta">
                                <div class="da-guild-name" title="${escapeHtml(g.name)}">${escapeHtml(g.name)}</div>
                                <div class="da-guild-id">
                                  ${escapeHtml(g.id)}
                                  ${g.missingFromBot ? `<span class="da-badge da-badge-warn">Bot absent</span>` : ""}
                                </div>
                              </div>
                            </div>
                            <span class="da-switch">
                              <input type="checkbox" data-guild-toggle="${escapeHtml(g.id)}" ${allowed ? "checked" : ""} ${
                                !this.canManage ? "disabled" : ""
                              }>
                              <span class="da-switch-slider"></span>
                            </span>
                          </label>
                        `;
                      })
                      .join("")}
                  </div>`
            }
          </div>

          <div class="da-section">
            <h4 class="da-section-title">
              Synchronisation des rôles → Groupes Keycloak
              <span class="da-badge da-badge-accent">${this.mappings.size} mapping(s)</span>
            </h4>

            <div class="da-tabs">
              ${allGuilds
                .map((g) => {
                  const count = this.countMappingsForGuild(g.id);
                  const active = g.id === this.selectedGuildId;
                  return `
                    <button type="button" class="da-tab ${active ? "is-active" : ""}" data-select-guild="${escapeHtml(g.id)}">
                      <span>${escapeHtml(g.name)}</span>
                      ${count > 0 ? `<span class="da-badge">${count}</span>` : ""}
                    </button>
                  `;
                })
                .join("")}
            </div>

            <div class="da-toolbar">
              <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
                <input
                  type="search"
                  class="da-input"
                  placeholder="Rechercher un rôle ou groupe..."
                  value="${escapeHtml(this.roleSearch)}"
                  data-action="search-roles"
                >
                <label class="da-checkbox-label">
                  <input type="checkbox" data-action="only-mapped" ${this.onlyMapped ? "checked" : ""}>
                  Afficher uniquement les rôles mappés
                </label>
              </div>
              ${
                this.canManage
                  ? `<div class="da-create-group-bar">
                       <input
                         type="text"
                         class="da-input"
                         style="min-width:170px;"
                         placeholder="Nouveau groupe Keycloak..."
                         value="${escapeHtml(this.newGroupName)}"
                         data-action="new-group-input"
                       >
                       <button type="button" class="da-btn da-btn-sm" data-action="create-group">+ Créer</button>
                     </div>`
                  : ""
              }
            </div>

            ${this.rolesError ? `<div class="da-alert da-alert-error">${escapeHtml(this.rolesError)}</div>` : ""}

            <div class="da-roles-list">
              ${
                !this.selectedGuildId
                  ? `<div class="da-empty">Sélectionne un serveur Discord ci-dessus.</div>`
                  : this.rolesLoadingGuild === this.selectedGuildId
                    ? `<div class="da-empty">Chargement des rôles Discord...</div>`
                    : displayedRoles.length === 0
                      ? `<div class="da-empty">Aucun rôle trouvé pour ce filtre.</div>`
                      : displayedRoles
                          .map((role) => {
                            const key = `${this.selectedGuildId}:${role.id}`;
                            const currentGroup = this.mappings.get(key)?.groupName || "";
                            return `
                              <div class="da-role-row ${currentGroup ? "is-mapped" : ""}">
                                <div class="da-role-left">
                                  <span class="da-role-dot" style="${role.color ? `background:${escapeHtml(role.color)}` : ""}"></span>
                                  <span class="da-role-name" title="${escapeHtml(role.name)} (${escapeHtml(role.id)})">
                                    ${escapeHtml(role.name)}
                                  </span>
                                  ${role.managed ? `<span class="da-badge">Bot/Intégration</span>` : ""}
                                  ${role.orphaned ? `<span class="da-badge da-badge-warn">Introuvable</span>` : ""}
                                </div>
                                <div class="da-role-right">
                                  <input
                                    type="text"
                                    class="da-input da-group-select"
                                    list="${DATALIST_ID}"
                                    placeholder="— Non mappé —"
                                    value="${escapeHtml(currentGroup)}"
                                    data-role-group="${escapeHtml(role.id)}"
                                    ${!this.canManage ? "disabled" : ""}
                                  >
                                  ${
                                    currentGroup && this.canManage
                                      ? `<button type="button" class="da-btn da-btn-ghost da-btn-sm" title="Retirer ce mapping" data-clear-role="${escapeHtml(
                                          role.id
                                        )}">✕</button>`
                                      : ""
                                  }
                                </div>
                              </div>
                            `;
                          })
                          .join("")
              }
            </div>
          </div>
        `
        }
      `;

      this.bindEvents();
    }

    bindEvents() {
      this.mountEl.querySelector('[data-action="toggle-raw"]')?.addEventListener("click", () => {
        this.showRawFields = !this.showRawFields;
        this.applyRawFieldsVisibility();
        this.render();
      });

      this.mountEl.querySelector('[data-action="reload"]')?.addEventListener("click", () => {
        this.rolesByGuild.clear();
        this.loadAll();
      });

      this.mountEl.querySelector('[data-action="save"]')?.addEventListener("click", () => {
        this.saveConfig();
      });

      this.mountEl.querySelectorAll("[data-guild-toggle]").forEach((cb) => {
        cb.addEventListener("change", (e) => {
          const guildId = e.target.getAttribute("data-guild-toggle");
          if (e.target.checked) {
            this.allowedGuilds.add(guildId);
          } else {
            this.allowedGuilds.delete(guildId);
          }
          this.dirty = true;
          this.notice = null;
          this.render();
        });
      });

      this.mountEl.querySelectorAll("[data-select-guild]").forEach((btn) => {
        btn.addEventListener("click", () => {
          const guildId = btn.getAttribute("data-select-guild");
          this.selectedGuildId = guildId;
          this.rolesError = null;
          this.render();
          this.loadRolesForGuild(guildId);
        });
      });

      const searchInput = this.mountEl.querySelector('[data-action="search-roles"]');
      if (searchInput) {
        searchInput.addEventListener("input", (e) => {
          const cursorPos = e.target.selectionStart;
          this.roleSearch = e.target.value;
          this.render();
          const next = this.mountEl.querySelector('[data-action="search-roles"]');
          if (next) {
            next.focus();
            next.setSelectionRange(cursorPos, cursorPos);
          }
        });
      }

      this.mountEl.querySelector('[data-action="only-mapped"]')?.addEventListener("change", (e) => {
        this.onlyMapped = e.target.checked;
        this.render();
      });

      const newGroupInput = this.mountEl.querySelector('[data-action="new-group-input"]');
      if (newGroupInput) {
        newGroupInput.addEventListener("input", (e) => {
          this.newGroupName = e.target.value;
        });
        newGroupInput.addEventListener("keydown", (e) => {
          if (e.key === "Enter") {
            e.preventDefault();
            this.createGroup();
          }
        });
      }

      this.mountEl.querySelector('[data-action="create-group"]')?.addEventListener("click", () => {
        this.createGroup();
      });

      this.mountEl.querySelectorAll("[data-role-group]").forEach((input) => {
        input.addEventListener("change", (e) => {
          const roleId = e.target.getAttribute("data-role-group");
          const groupName = e.target.value.trim();
          const key = `${this.selectedGuildId}:${roleId}`;
          if (groupName) {
            this.mappings.set(key, { guildId: this.selectedGuildId, roleId, groupName });
          } else {
            this.mappings.delete(key);
          }
          this.dirty = true;
          this.notice = null;
          this.render();
        });
      });

      this.mountEl.querySelectorAll("[data-clear-role]").forEach((btn) => {
        btn.addEventListener("click", () => {
          const roleId = btn.getAttribute("data-clear-role");
          this.mappings.delete(`${this.selectedGuildId}:${roleId}`);
          this.dirty = true;
          this.notice = null;
          this.render();
        });
      });
    }
  }

  let activeRouteKey = null;

  function tryMountPanel() {
    const route = parseDiscordSettingsRoute();
    const existing = document.getElementById(PANEL_ID);

    if (!route) {
      if (existing) existing.remove();
      activeRouteKey = null;
      return;
    }

    const routeKey = `${route.realm}::${route.alias}`;
    if (existing && activeRouteKey === routeKey) {
      return;
    }

    const { allowedGroup } = findRawFieldContainers();
    if (!allowedGroup || !allowedGroup.parentNode) {
      return;
    }

    if (existing) existing.remove();
    const mountEl = document.createElement("div");
    mountEl.id = PANEL_ID;
    allowedGroup.parentNode.insertBefore(mountEl, allowedGroup);

    activeRouteKey = routeKey;
    const panel = new DiscordAdminPanel(route, mountEl);
    panel.init();
  }

  window.addEventListener("hashchange", tryMountPanel);
  window.addEventListener("popstate", tryMountPanel);

  const observer = new MutationObserver(() => {
    tryMountPanel();
  });

  if (document.body) {
    observer.observe(document.body, { childList: true, subtree: true });
    tryMountPanel();
  } else {
    document.addEventListener("DOMContentLoaded", () => {
      observer.observe(document.body, { childList: true, subtree: true });
      tryMountPanel();
    });
  }
})();
