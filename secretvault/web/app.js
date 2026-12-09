"use strict";
// Todo el contenido se pinta con textContent: nada de lo guardado se interpreta como HTML.

const main = document.getElementById("main");
const message = document.getElementById("message");
let token = sessionStorage.getItem("session") || "";
let view = "panel";

function el(tag, props = {}, ...children) {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children.filter((c) => c !== null && c !== false));
  return node;
}

function say(text, isError = false) {
  message.textContent = text;
  message.className = isError ? "error" : "";
  message.hidden = !text;
}

async function api(method, route, body) {
  const response = await fetch(`/api/${route}`, {
    method,
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: body ? JSON.stringify(body) : undefined,
  });
  const result = await response.json();
  if (!response.ok) {
    if (response.status === 401 && route !== "session") signedOut();
    throw new Error(result.error || `error ${response.status}`);
  }
  return result;
}

// Los fallos de cualquier acción se muestran arriba.
function button(label, action, className = "") {
  return el("button", {
    type: "button", textContent: label, className,
    onclick: async () => { say(""); try { await action(); } catch (error) { say(error.message, true); } },
  });
}

// Acciones destructivas: hay que pulsar dos veces.
function confirmButton(label, action) {
  const node = button(label, async () => {
    if (node.dataset.armed) return action();
    node.dataset.armed = "1";
    node.textContent = `Confirmar: ${label.toLowerCase()}`;
    setTimeout(() => { delete node.dataset.armed; node.textContent = label; }, 4000);
  }, "danger");
  return node;
}

// Lista y detalle se desplazan por separado; al repintar la misma vista la lista no vuelve arriba.
function renderSplit(node) {
  const previous = main.querySelector(".split");
  const top = previous?.dataset.view === view ? previous.querySelector(".list").scrollTop : 0;
  node.dataset.view = view;
  main.replaceChildren(node);
  node.querySelector(".list").scrollTop = top;
}

main.addEventListener("click", (event) => {
  const detail = event.target.closest(".split .list") && main.querySelector(".split > section");
  if (detail) detail.scrollTop = 0;
});

async function signedOut() {
  token = "";
  sessionStorage.removeItem("session");
  for (const node of document.querySelectorAll("nav, #backup, #logout")) node.hidden = true;
  const status = await (await fetch("/api/session")).json();
  if (token) return;
  if (!status.password_set) {
    main.replaceChildren(el("div", { className: "card login" },
      el("h2", { textContent: status.error ? "Vault no disponible" : "Falta la contraseña" }),
      el("p", { textContent: status.error || "Defínela una vez en una terminal y recarga esta página:" }),
      status.error ? "" : el("code", { textContent: "svault ui-password" })));
    return;
  }
  const password = el("input", { type: "password", name: "password", autocomplete: "current-password",
    required: true, placeholder: "Contraseña", ariaLabel: "Contraseña" });
  const form = el("form", { className: "card login" },
    el("h2", { textContent: "Entrar" }),
    el("input", { name: "username", autocomplete: "username", value: "secret_vault", hidden: true }),
    el("p", {}, password),
    el("button", { type: "submit", textContent: "Entrar", className: "primary" }));
  form.onsubmit = async (event) => {
    event.preventDefault();
    say("");
    try {
      token = (await api("POST", "session", { password: password.value })).token;
      sessionStorage.setItem("session", token);
      await enter();
    } catch (error) {
      say(error.message, true);
    }
  };
  main.replaceChildren(form);
  password.focus();
}

// ---------- generador ----------

const PRESETS = {
  normal: { kind: "password", length: 16, lower: true, upper: true, digits: true, symbols: false },
  fuerte: { kind: "password", length: 24, lower: true, upper: true, digits: true, symbols: true },
  maxima: { kind: "token", length: 43 },
};

function generatorPanel(onValue) {
  const field = (node, label) => el("label", { className: "inline" }, node, ` ${label}`);
  const preset = el("select", { ariaLabel: "Complejidad" },
    ...[["normal", "Normal (16, letras y dígitos)"], ["fuerte", "Fuerte (24, con símbolos)"],
        ["maxima", "Máxima (token de 256 bits)"], ["custom", "Personalizada"]]
      .map(([value, text]) => el("option", { value, textContent: text })));
  preset.value = "fuerte";
  const kind = el("select", { ariaLabel: "Tipo" },
    ...[["password", "Contraseña"], ["token", "Token (base64url)"], ["hex", "Hexadecimal"]]
      .map(([value, text]) => el("option", { value, textContent: text })));
  const length = el("input", { type: "number", min: 8, max: 256, ariaLabel: "Longitud" });
  const boxes = Object.fromEntries(["lower", "upper", "digits", "symbols", "avoid_ambiguous"]
    .map((key) => [key, el("input", { type: "checkbox" })]));
  const classes = el("span", {}, field(boxes.lower, "a-z"), field(boxes.upper, "A-Z"), field(boxes.digits, "0-9"),
    field(boxes.symbols, "símbolos"), field(boxes.avoid_ambiguous, "sin ambiguos (O0Il1)"));
  const result = el("p", { className: "muted" });
  const panel = el("div", { className: "generator", hidden: true });

  const fill = (values) => {
    kind.value = values.kind; length.value = values.length;
    for (const key of Object.keys(boxes)) boxes[key].checked = Boolean(values[key]);
  };
  const refresh = async () => {
    classes.hidden = kind.value !== "password";
    try {
      const made = await api("POST", "generate", { kind: kind.value, length: Number(length.value),
        ...Object.fromEntries(Object.entries(boxes).map(([k, b]) => [k, b.checked])) });
      onValue(made.value);
      result.className = "muted";
      result.textContent = `Entropía ≈ ${made.entropy_bits} bits · ${made.rating}`;
    } catch (error) {
      result.className = "warn";
      result.textContent = error.message;
    }
  };
  preset.onchange = () => { if (preset.value !== "custom") fill(PRESETS[preset.value]); refresh(); };
  for (const node of [kind, length, ...Object.values(boxes)]) {
    node.onchange = () => { preset.value = "custom"; refresh(); };
  }
  fill(PRESETS.fuerte);
  panel.append(el("div", { className: "row" }, preset, kind, field(length, "caracteres")), classes,
    el("div", { className: "row" }, button("Generar otro", refresh, "primary"), result));
  panel.refresh = refresh;
  return panel;
}

// ---------- secretos ----------

const MAX_FILE = 1024 * 1024;
const isFile = (v) => v !== null && typeof v === "object" && "$file" in v && "content" in v;
const asText = (v) => (typeof v === "string" ? v : JSON.stringify(v));

function expiry(date) {
  if (!date) return null;
  const days = Math.ceil((new Date(date) - new Date()) / 86400000);
  if (days < 0) return `caducado hace ${-days} días`;
  return days <= 30 ? `caduca en ${days} días` : null;
}

function download(value) {
  const bytes = Uint8Array.from(atob(value.content), (c) => c.charCodeAt(0));
  const url = URL.createObjectURL(new Blob([bytes]));
  el("a", { href: url, download: value.$file }).click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function readBase64(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result.slice(reader.result.indexOf(",") + 1));
    reader.onerror = () => reject(new Error("No se pudo leer el archivo"));
    reader.readAsDataURL(file);
  });
}

// Botón que abre el selector de archivos.
function picker(label, onFile) {
  const input = el("input", { type: "file", hidden: true });
  input.onchange = async () => {
    say("");
    try { if (input.files[0]) await onFile(input.files[0]); } catch (error) { say(error.message, true); }
    input.value = "";
  };
  return el("span", {}, input, button(label, () => input.click()));
}

async function showSecrets(selected) {
  const { secrets, tags } = await api("GET", "secrets");
  const list = el("div", { className: "list" });
  const detail = el("section");
  const filter = el("input", { placeholder: "Filtrar (texto o #etiqueta)…", ariaLabel: "Filtrar secretos" });
  const paint = () => {
    const needle = filter.value.toLowerCase();
    const shown = secrets.filter((s) => `${s.path} ${s.description} ${s.tags.map((t) => `#${t}`).join(" ")}`
      .toLowerCase().includes(needle));
    list.replaceChildren(...shown.map((s) => {
      const item = button("", () => showSecrets(s.path),
        [s.path === selected && "active", s.deleted && "deleted"].filter(Boolean).join(" "));
      item.append(el("div", { textContent: s.path }),
        s.tags.length ? el("small", { className: "tags", textContent: s.tags.map((t) => `#${t}`).join(" ") + " " }) : "",
        el("small", { className: "muted", textContent: s.apps.length ? `usa: ${s.apps.join(", ")}` : "sin apps" }),
        expiry(s.expires) ? el("small", { className: "warn", textContent: ` ⚠ ${expiry(s.expires)}` }) : "");
      return item;
    }));
    if (!shown.length) list.append(el("span", { className: "muted", textContent: "No hay secretos" }));
  };
  filter.oninput = paint;
  paint();
  renderSplit(el("div", { className: "split" },
    el("aside", {}, button("Nuevo secreto", () => editSecret(detail), "primary"), el("p", {}, filter),
      Object.keys(tags).length ? el("p", {}, ...Object.entries(tags).map(([t, n]) =>
        button(`#${t} (${n})`, () => { filter.value = `#${t}`; paint(); }, "chip"))) : "",
      list),
    detail));
  if (selected) await openSecret(detail, selected);
}

function usedBy(access) {
  if (!access.length) return el("p", { className: "muted", textContent: "Ninguna. Relaciónalo desde «Apps»." });
  return el("ul", {}, ...access.map((a) => el("li", {}, button(a.name, () => show("apps", a.name), "link"),
    ` ${[a.read && "lee", a.write && "escribe"].filter(Boolean).join(" y ")}`)));
}

async function openSecret(detail, path) {
  const info = await api("GET", `secret?path=${encodeURIComponent(path)}`);
  const audit = await api("GET", `audit?path=${encodeURIComponent(path)}`);
  const meta = info.metadata;
  const current = meta.versions[meta.current_version];
  const deleted = Boolean(current && (current.deletion_time || current.destroyed));
  const values = el("div");
  let revealed = false;
  const paint = (data) => values.replaceChildren(...info.fields.map((f) => el("div", { className: "row" },
    el("code", { className: "name", textContent: f.name }),
    f.file
      ? el("span", { className: "value" }, `📄 ${f.file} `, button("Descargar", async () => {
          download((await api("POST", "secret/reveal", { path })).data[f.name]);
        }))
      : el("code", { className: data ? "value" : "value muted", textContent: data ? asText(data[f.name]) : "••••••••" }))));
  paint();
  const reveal = button("Mostrar valores", async () => {
    paint(revealed ? null : (await api("POST", "secret/reveal", { path })).data);
    revealed = !revealed;
    reveal.textContent = revealed ? "Ocultar valores" : "Mostrar valores";
  });
  const act = (route, text, next) => async () => { await api("POST", route, { path }); await showSecrets(next); say(text); };
  const newName = el("input", { value: path, ariaLabel: "Ruta nueva" });
  const versions = Object.entries(meta.versions).reverse().map(([number, v]) => el("div", { className: "row" },
    el("span", { textContent: `v${number} · ${when(v.created_time)}${v.deletion_time ? " · borrada" : ""}` }),
    Number(number) !== meta.current_version && !v.deletion_time && !v.destroyed
      ? confirmButton("Restaurar", async () => {
          await api("POST", "secret/restore", { path, version: Number(number) });
          await showSecrets(path);
          say(`Restaurada la versión ${number} como versión nueva`);
        })
      : ""));
  detail.replaceChildren(
    el("h2", { textContent: path }),
    info.description ? el("p", { textContent: info.description }) : "",
    info.tags.length ? el("p", { className: "tags", textContent: info.tags.map((t) => `#${t}`).join("  ") }) : "",
    el("p", { className: "muted", textContent:
      `Versión ${meta.current_version} · cambiado ${when(meta.updated_time)}${info.expires ? ` · caduca el ${info.expires}` : ""}${info.rotate_days !== "" ? ` · aviso de antigüedad: ${info.rotate_days ? `${info.rotate_days} días` : "desactivado"}` : ""}` }),
    expiry(info.expires) ? el("p", { className: "warn", textContent: `⚠ ${expiry(info.expires)}` }) : "",
    deleted ? el("p", { textContent: "La última versión está borrada." }) : values,
    el("div", { className: "row" },
      !deleted && reveal,
      !deleted && button("Editar", async () => {
        const { data } = await api("POST", "secret/reveal", { path });
        editSecret(detail, path, data, info);
      }),
      deleted ? button("Recuperar", act("secret/undelete", "Recuperado", path))
              : confirmButton("Borrar", act("secret/delete", "Borrado (se puede recuperar)", path)),
      confirmButton("Eliminar para siempre", act("secret/purge", "Eliminado con todas sus versiones"))),
    el("h3", { textContent: "Apps que lo usan" }),
    usedBy(info.access),
    el("details", {}, el("summary", { textContent: "Renombrar" }),
      el("p", { className: "muted", textContent: "Las apps relacionadas se actualizan solas. Los comandos con --secret y el código que use esta ruta, no." }),
      el("div", { className: "row" }, el("span", { className: "value" }, newName),
        button("Renombrar", async () => {
          const result = await api("POST", "secret/rename", { path, to: newName.value.trim() });
          await showSecrets(result.path);
          say("Renombrado");
        }))),
    el("details", {}, el("summary", { textContent: "Versiones" }), ...versions),
    el("details", {}, el("summary", { textContent: "Últimos accesos" }), auditTable(audit.entries)));
}

function editSecret(detail, path = "", data = {}, info = null) {
  const name = el("input", { value: path, placeholder: "nombre, p. ej. openai o tienda/env", disabled: Boolean(path), ariaLabel: "Ruta" });
  const description = el("input", { value: info?.description || "", placeholder: "Descripción (no pongas secretos aquí)", ariaLabel: "Descripción" });
  const expires = el("input", { type: "date", value: info?.expires || "", ariaLabel: "Fecha de caducidad" });
  const rotate = el("input", { type: "number", min: 0, max: 3650, value: info?.rotate_days ?? "", placeholder: "política",
    ariaLabel: "Rotación en días" });
  const tags = el("input", { value: (info?.tags || []).join(", "), placeholder: "Etiquetas = grupos, separadas por comas (p. ej. tienda, equipo-a)",
    ariaLabel: "Etiquetas" });
  const rows = el("div");

  const addRow = (key = "", value = "") => {
    const keyInput = el("input", { value: key, placeholder: "CLAVE", className: "name", ariaLabel: "Clave" });
    const row = el("div", { className: "row" }, keyInput);
    let content, generate = "", panel = null;
    if (isFile(value)) {
      content = el("span", { className: "value" }, `📄 ${value.$file}`);
      row.entry = () => [keyInput.value.trim(), value];
    } else {
      const text = asText(value);
      const input = el("textarea", { value: text, rows: text.includes("\n") ? 5 : 1, placeholder: "valor",
        className: "value", ariaLabel: "Valor", spellcheck: false, autocomplete: "off" });
      content = input;
      // Si no se toca, se conserva el valor original aunque no fuera un texto.
      row.entry = () => [keyInput.value.trim(), input.value === text ? value : input.value];
      generate = button("Generar", () => { panel.hidden = !panel.hidden; if (!panel.hidden) panel.refresh(); });
      panel = generatorPanel((generated) => { input.value = generated; input.rows = Math.min(4, Math.ceil(generated.length / 40)); });
    }
    row.append(content, generate, button("Quitar", () => row.remove()));
    if (panel) row.append(panel);
    rows.append(row);
    return row;
  };
  const dropEmpty = () => [...rows.children].forEach((row) => {
    const [key, value] = row.entry();
    if (!key && value === "") row.remove();
  });
  Object.entries(data).forEach(([k, v]) => addRow(k, v));
  if (!rows.children.length) addRow();

  detail.replaceChildren(
    el("h2", { textContent: path ? `Editar ${path}` : "Nuevo secreto" }),
    path ? el("p", { className: "muted", textContent: "Cambiar un valor aquí no lo cambia en la app o servicio al que pertenece: hazlo también allí." }) : "",
    el("p", {}, name), el("p", {}, description), el("p", {}, tags),
    el("div", { className: "row" }, el("span", { textContent: "Caduca (opcional):" }), el("span", {}, expires)),
    el("div", { className: "row" }, el("span", { textContent: "Avisar si el valor no cambia en (días):" }), el("span", {}, rotate),
      el("small", { className: "muted", textContent: "Vacío = lo que diga la política global; 0 = nunca" })),
    rows,
    el("div", { className: "row" },
      button("Añadir campo", () => addRow()),
      picker("Añadir archivo", async (file) => {
        if (file.size > MAX_FILE) throw new Error("El archivo supera 1 MB");
        const key = file.name.replace(/[^A-Za-z0-9]+/g, "_").replace(/^(\d)/, "_$1").toUpperCase();
        dropEmpty();
        addRow(key, { $file: file.name, content: await readBase64(file) });
      }),
      picker("Importar .env", async (file) => {
        const parsed = (await api("POST", "parse-env", { text: (await file.text()).replace(/^\uFEFF/, "") })).data;
        dropEmpty();
        Object.entries(parsed).forEach(([k, v]) => addRow(k, v));
        say(`${Object.keys(parsed).length} variables cargadas: revisa y guarda`);
      })),
    el("div", { className: "row" },
      button("Guardar", async () => {
        const entries = [...rows.children].map((row) => row.entry()).filter(([key]) => key);
        if (!entries.length) throw new Error("Añade al menos un campo");
        if (new Set(entries.map(([k]) => k)).size !== entries.length) throw new Error("Hay campos repetidos");
        const target = name.value.trim();
        const result = await api("PUT", "secret", { path: target, data: Object.fromEntries(entries),
          cas: info ? info.metadata.current_version : 0, description: description.value.trim(), expires: expires.value,
          tags: tags.value.split(",").map((t) => t.trim()).filter(Boolean),
          rotate_days: rotate.value });
        await showSecrets(target);
        say(result.access.length
          ? `Guardado. Lo usan: ${result.access.map((a) => a.name).join(", ")}. Reciben el cambio al reiniciarse.`
          : "Guardado");
      }, "primary"),
      button("Cancelar", () => showSecrets(path || undefined))));
}

// ---------- políticas ----------

const CAPABILITIES = [["read", "leer"], ["list", "listar"], ["create", "crear"], ["update", "cambiar"],
  ["patch", "modificar campos"], ["delete", "borrar"]];
const capName = Object.fromEntries(CAPABILITIES);
const ruleText = (rule) => `${"tag" in rule ? `etiqueta #${rule.tag}` : `ruta ${rule.path}`}: ${rule.capabilities.map((c) => capName[c]).join(", ")}`;

async function showPolicies(selected) {
  const { policies, tags, presets } = await api("GET", "policies");
  const detail = el("section");
  const list = el("div", { className: "list" }, ...policies.map((p) => {
    const item = button("", () => showPolicies(p.name), p.name === selected ? "active" : "");
    item.append(el("div", { textContent: p.name }),
      el("small", { className: "muted", textContent: p.apps.length ? `apps: ${p.apps.join(", ")}` : "sin apps" }));
    return item;
  }));
  renderSplit(el("div", { className: "split" },
    el("aside", {}, button("Nueva política", () => editPolicy(detail, null, tags, presets), "primary"), list), detail));
  const policy = policies.find((p) => p.name === selected);
  if (policy) {
    detail.replaceChildren(
      el("h2", { textContent: policy.name }),
      policy.description ? el("p", { textContent: policy.description }) : "",
      el("ul", {}, ...policy.rules.map((r) => el("li", { textContent: ruleText(r) }))),
      el("p", { textContent: policy.apps.length ? `La usan: ${policy.apps.join(", ")}` : "Ninguna app la usa." }),
      el("div", { className: "row" },
        button("Editar", () => editPolicy(detail, policy, tags, presets)),
        confirmButton("Eliminar", async () => {
          await api("POST", "policies/remove", { name: policy.name });
          await showPolicies();
          say("Política eliminada: las apps pierden esos permisos");
        })));
  } else {
    detail.append(el("p", { className: "muted", textContent:
      "Una política es un conjunto de permisos con nombre. Se da a las apps; si cambia, cambia para todas." }),
    el("p", { className: "muted", textContent:
      "Cada regla se aplica a una etiqueta (todos los secretos con ella) o a una ruta (tienda/*). Lector: leer y listar. Rotador: leer y crear versiones, sin borrar. Gestor: todo salvo destruir versiones (eso es del administrador)." }));
  }
}

function editPolicy(detail, policy, tags, presets) {
  const name = el("input", { value: policy?.name || "", disabled: Boolean(policy), placeholder: "nombre-de-la-politica", ariaLabel: "Nombre" });
  const description = el("input", { value: policy?.description || "", placeholder: "Descripción", ariaLabel: "Descripción" });
  const rows = el("div");
  const tagList = el("datalist", { id: "tag-options" }, ...Object.keys(tags).map((t) => el("option", { value: t })));
  const addRule = (rule = { tag: "", capabilities: presets.lector }) => {
    const kind = el("select", { ariaLabel: "Tipo de regla" },
      el("option", { value: "tag", textContent: "Etiqueta" }), el("option", { value: "path", textContent: "Ruta" }));
    kind.value = "path" in rule ? "path" : "tag";
    const target = el("input", { value: rule.tag ?? rule.path ?? "", placeholder: "tienda  /  tienda/*", ariaLabel: "Etiqueta o ruta" });
    target.setAttribute("list", "tag-options");
    const boxes = Object.fromEntries(CAPABILITIES.map(([key, label]) => [key,
      el("input", { type: "checkbox", checked: rule.capabilities.includes(key) })]));
    const preset = el("select", { ariaLabel: "Plantilla" }, el("option", { value: "", textContent: "Plantilla…" }),
      ...Object.keys(presets).map((p) => el("option", { value: p, textContent: p })));
    preset.onchange = () => { for (const [key, box] of Object.entries(boxes)) box.checked = presets[preset.value]?.includes(key) ?? box.checked; };
    const row = el("div", { className: "card" },
      el("div", { className: "row" }, kind, el("span", { className: "value" }, target), preset, button("Quitar", () => row.remove())),
      el("div", { className: "row" }, ...CAPABILITIES.map(([key, label]) => el("label", { className: "inline" }, boxes[key], ` ${label}`))));
    row.rule = () => ({ [kind.value]: target.value.trim(), capabilities: Object.keys(boxes).filter((k) => boxes[k].checked) });
    rows.append(row);
  };
  (policy?.rules || [undefined]).forEach((r) => addRule(r));
  detail.replaceChildren(
    el("h2", { textContent: policy ? `Editar ${policy.name}` : "Nueva política" }),
    el("p", {}, name), el("p", {}, description), tagList, rows,
    el("div", { className: "row" },
      button("Añadir regla", () => addRule()),
      button("Guardar", async () => {
        const saved = name.value.trim();
        await api("POST", "policies", { name: saved, description: description.value.trim(),
          rules: [...rows.children].map((r) => r.rule()) });
        await showPolicies(saved);
        say("Política guardada: se aplica de inmediato a las apps que la tienen");
      }, "primary"),
      button("Cancelar", () => showPolicies(policy?.name))));
}

// ---------- apps ----------

async function showApps(selected, credentials) {
  const { apps } = await api("GET", "apps");
  const detail = el("section");
  const name = el("input", { placeholder: "nombre-de-la-app", ariaLabel: "Nombre de la app nueva" });
  const list = el("div", { className: "list" }, ...apps.map((app) => {
    const item = button("", () => showApps(app.name), app.name === selected ? "active" : "");
    item.append(el("div", { textContent: app.name }), el("small", { className: "muted", textContent:
      app.links.length ? app.links.map((l) => l.path).join(", ") : "sin secretos" }));
    return item;
  }));
  renderSplit(el("div", { className: "split" },
    el("aside", {},
      el("div", { className: "row" }, el("span", { className: "value" }, name),
        button("Crear app", async () => {
          const created = name.value.trim();
          await api("POST", "apps", { name: created });
          await showApps(created);
        }, "primary")),
      list),
    detail));
  const app = apps.find((a) => a.name === selected);
  if (app) await openApp(detail, app, credentials);
}

// Ficha de una app: primero se ve lo que tiene asociado; «Editar» muestra todo para marcar o desmarcar.
async function openApp(detail, app, credentials) {
  const { secrets } = await api("GET", "secrets");
  const { policies } = await api("GET", "policies");
  const command = `svault run --app ${app.name} -- <comando de la app>`;
  const snippet = `import svault\n\nsecretos = svault.load("${app.name}")`;
  const used = secrets.filter((s) => s.apps.includes(app.name) || app.links.some((l) => l.path === s.path));
  // Nombres de las variables que recibe la app (nunca los valores).
  const details = await Promise.all(used.map((secret) => api("GET", `secret?path=${encodeURIComponent(secret.path)}`)));
  const cards = used.map((secret, index) => {
    const link = app.links.find((l) => l.path === secret.path);
    const variables = details[index].fields.map((f) => {
      const name = link?.aliases[f.name] || f.name;
      const notes = [name !== f.name ? `campo ${f.name}` : "", f.file ? `archivo ${f.file}` : ""].filter(Boolean).join(", ");
      return el("div", {}, el("code", { textContent: name }),
        notes ? el("small", { className: "muted", textContent: ` (${notes})` }) : "");
    });
    return el("div", { className: "card" },
      el("div", { className: "row" },
        el("strong", { className: "value", textContent: secret.path }),
        el("span", { className: "muted", textContent: [link ? (link.write ? "lee y cambia" : "lee") : "por política",
          secret.deleted ? "borrado" : ""].filter(Boolean).join(" · ") }),
        button("Ver", () => show("secrets", secret.path))),
      el("div", { className: "variables" }, ...variables));
  });
  detail.replaceChildren(
    el("h2", { textContent: app.name }),
    el("p", { className: "muted", textContent: app.last_used ? `Último acceso: ${when(app.last_used)}` : "Todavía no ha pedido nada." }),
    credentials ? el("div", { className: "card" },
      el("h3", { textContent: "Credenciales para la API (solo se muestran ahora)" }),
      el("p", {}, "role_id: ", el("code", { textContent: credentials.role_id })),
      el("p", {}, "secret_id: ", el("code", { textContent: credentials.secret_id }))) : "",
    el("div", { className: "row" },
      el("h3", { className: "value", textContent: `Secretos asociados (${used.length})` }),
      button("Editar", () => editApp(detail, app, secrets, policies), "primary")),
    cards.length ? el("div", {}, ...cards)
                 : el("p", { className: "muted", textContent: "No tiene ninguno. Pulsa «Editar» para asociarlos." }),
    app.policies.length ? el("p", { textContent: `Políticas: ${app.policies.join(", ")}` }) : "",
    el("details", {}, el("summary", { textContent: "Cómo integrarla" }),
      el("p", { textContent: "App en Python, con la librería svault-client:" }), el("pre", { textContent: snippet }),
      el("p", { textContent: app.connected ? "Conectada: la librería ya tiene su credencial."
        : "Antes hay que conectarla una vez." }),
      confirmButton(app.connected ? "Volver a conectar" : "Conectar", async () => {
        await api("POST", "apps/connect", { name: app.name });
        await showApps(app.name);
        say("App conectada. El secret_id anterior de esta app ya no vale.");
      }),
      el("p", { textContent: "Otros programas (se les pasan como variables de entorno):" }), el("code", { textContent: command })),
    el("details", { open: Boolean(credentials) }, el("summary", { textContent: "Acceso por API (apps que usan hvac)" }),
      el("p", {}, "role_id: ", el("code", { textContent: app.role_id })),
      app.patterns.length ? el("ul", {}, ...app.patterns.map((r) => el("li", {}, el("code", { textContent: r.path }), ` ${r.capabilities.join(", ")}`))) : "",
      confirmButton("Generar secret_id nuevo", async () => showApps(app.name, await api("POST", "apps/rotate", { name: app.name })))),
    el("p", {}, confirmButton("Eliminar app", async () => { await api("POST", "apps/remove", { name: app.name }); await showApps(); })));
}

function editApp(detail, app, secrets, policies) {
  const policyChoices = policies.map((policy) => ({ policy,
    box: el("input", { type: "checkbox", checked: app.policies.includes(policy.name) }) }));
  const choices = secrets.map((secret) => {
    const link = app.links.find((l) => l.path === secret.path);
    const use = el("input", { type: "checkbox", checked: Boolean(link) });
    const write = el("input", { type: "checkbox", checked: Boolean(link?.write) });
    const aliases = {};
    const names = el("div", { className: "aliases", hidden: true });
    const loadNames = async () => {
      if (names.childElementCount) return;
      const { fields } = await api("GET", `secret?path=${encodeURIComponent(secret.path)}`);
      names.append(...fields.map((f) => {
        aliases[f.name] = el("input", { value: link?.aliases[f.name] || "", placeholder: f.name, ariaLabel: `Variable para ${f.name}` });
        return el("div", { className: "row" }, el("code", { className: "name", textContent: `${f.name} →` }),
          el("span", { className: "value" }, aliases[f.name]));
      }));
    };
    const node = el("div", { className: "card" },
      el("div", { className: "row" },
        el("label", {}, use, ` ${secret.path}`),
        el("label", { className: "muted" }, write, " puede cambiarlo"),
        button("Nombres de variable", async () => { await loadNames(); names.hidden = !names.hidden; })),
      names);
    return {
      node,
      path: secret.path,
      linked: Boolean(link),
      value: () => use.checked && {
        path: secret.path, write: write.checked,
        // Si no se abrió el panel, se conservan los nombres guardados.
        aliases: names.childElementCount
          ? Object.fromEntries(Object.entries(aliases).map(([k, i]) => [k, i.value.trim()]))
          : link?.aliases || {},
      },
    };
  });

  // Primero las que ya están marcadas.
  choices.sort((x, y) => Number(y.linked) - Number(x.linked) || x.path.localeCompare(y.path));
  const filter = el("input", { placeholder: "Filtrar secretos…", ariaLabel: "Filtrar secretos" });
  filter.oninput = () => {
    for (const c of choices) c.node.hidden = !c.path.toLowerCase().includes(filter.value.toLowerCase());
  };
  detail.replaceChildren(
    el("h2", { textContent: `Editar ${app.name}` }),
    el("h3", { textContent: "Secretos" }),
    choices.length ? el("div", {}, el("p", {}, filter), ...choices.map((c) => c.node))
                   : el("p", { className: "muted", textContent: "Aún no hay secretos: créalos en «Secretos»." }),
    el("h3", { textContent: "Políticas" }),
    policyChoices.length ? el("div", {}, ...policyChoices.map(({ policy, box }) => el("div", { className: "card" },
      el("label", {}, box, ` ${policy.name}`),
      el("small", { className: "muted", textContent: ` ${policy.description || ""}` }),
      el("div", { className: "muted" }, ...policy.rules.map((r) => el("div", { textContent: ruleText(r) }))))))
      : el("p", { className: "muted", textContent: "Todavía no hay políticas: créalas en «Políticas»." }),
    el("div", { className: "row actions" },
      button("Guardar", async () => {
        await api("POST", "apps/links", { name: app.name,
          links: choices.map((c) => c.value()).filter(Boolean),
          policies: policyChoices.filter((c) => c.box.checked).map((c) => c.policy.name) });
        await showApps(app.name);
        say("Guardado. Reinicia la app para que reciba los cambios.");
      }, "primary"),
      button("Cancelar", () => showApps(app.name))));
}

// ---------- registro ----------

function when(time) {
  return new Date(time).toLocaleString("es-ES");
}

function auditTable(entries) {
  if (!entries.length) return el("p", { className: "muted", textContent: "Sin accesos." });
  const row = (cells, tag = "td") => el("tr", {}, ...cells.map((c) => el(tag, { textContent: c })));
  return el("div", { className: "scroll" }, el("table", {},
    row(["Cuándo", "Quién", "Qué", "Ruta", "Resultado"], "th"),
    ...entries.map((e) => row([when(e.time), e.actor, e.operation, e.path, e.status]))));
}

async function showAudit() {
  const { entries, broken } = await api("GET", "audit");
  main.replaceChildren(
    el("p", { textContent: broken ? `⚠ El registro está alterado a partir de la entrada ${broken}` : "Registro íntegro." }),
    auditTable(entries));
}

// ---------- arranque ----------

// ---------- panel ----------

const SEVERITY = { critical: ["Crítico", "bad"], warning: ["Aviso", "warn"], info: ["Info", "muted"] };

function bars(days) {
  const top = Math.max(1, ...days.map((d) => d.apps + d.admin));
  return el("div", { className: "bars", role: "img", ariaLabel: "Accesos de los últimos 14 días" },
    ...days.map((d) => {
      const column = el("div", { className: "bar", title: `${d.day}: ${d.apps} de apps, ${d.admin} de administración` });
      const part = (n, cls) => { const x = el("div", { className: cls }); x.style.height = `${(n / top) * 100}%`; return x; };
      column.append(part(d.apps, "apps"), part(d.admin, "admin"), el("small", { textContent: d.day.slice(8) }));
      return column;
    }));
}

function age(stamp) {
  if (!stamp) return "nunca";
  const minutes = Math.round((Date.now() - new Date(stamp)) / 60000);
  if (minutes < 60) return `hace ${Math.max(minutes, 0)} min`;
  return minutes < 2880 ? `hace ${Math.round(minutes / 60)} h` : `hace ${Math.round(minutes / 1440)} días`;
}

async function showDashboard() {
  const d = await api("GET", "dashboard");
  const stat = (n, label, target) => el("div", { className: "stat" },
    el("strong", { textContent: n }), el("span", { className: "muted", textContent: label }));
  const checks = [
    [d.findings.critical === 0, d.findings.critical ? `${d.findings.critical} crítico(s)` : "Sin hallazgos críticos"],
    [d.state.audit_ok, d.state.audit_ok ? "Registro íntegro" : "Registro alterado"],
    [Boolean(d.state.backup), d.state.backup ? `Última copia ${age(d.state.backup)}` : "Sin copias de seguridad"],
    [d.state.password_set, d.state.password_set ? "Web protegida con contraseña" : "La web no tiene contraseña"],
  ];
  main.replaceChildren(
    el("div", { className: "stats" }, stat(d.counts.secrets, "secretos"), stat(d.counts.apps, "apps"),
      stat(d.counts.versions, "versiones guardadas"),
      stat(d.findings.warning + d.findings.critical, "avisos de gobernanza")),
    el("div", { className: "card" }, el("h3", { textContent: "Estado" }),
      ...checks.map(([ok, text]) => el("p", { className: ok ? "" : "warn", textContent: `${ok ? "✓" : "⚠"} ${text}` })),
      d.findings.critical + d.findings.warning + d.findings.info
        ? button("Ver gobernanza", () => show("governance")) : ""),
    el("div", { className: "card" }, el("h3", { textContent: "Accesos en 14 días" }), bars(d.activity),
      el("p", { className: "muted" }, el("span", { className: "apps-key", textContent: "■" }), " apps  ",
        el("span", { className: "admin-key", textContent: "■" }), " administración")),
    el("div", { className: "columns" },
      el("div", { className: "card" }, el("h3", { textContent: "Secretos más leídos (30 días)" }),
        d.top.length ? el("ol", {}, ...d.top.map((t) => el("li", {},
          button(t.path, () => show("secrets", t.path), "link"), ` · ${t.reads}`)))
                     : el("p", { className: "muted", textContent: "Aún sin lecturas." })),
      el("div", { className: "card" }, el("h3", { textContent: "Apps" }),
        d.apps.length ? el("ul", {}, ...d.apps.map((a) => el("li", {},
          button(a.name, () => show("apps", a.name), "link"), ` · ${a.secrets} secreto(s) · ${age(a.last_used)}`)))
                      : el("p", { className: "muted", textContent: "Todavía no hay apps." }))),
    el("div", { className: "card" }, el("h3", { textContent: "Actividad reciente" }), auditTable(d.recent)));
}

// ---------- gobernanza ----------

async function showGovernance() {
  const { policy, findings } = await api("GET", "governance");
  const number = (key, label, help) => {
    const input = el("input", { type: "number", value: policy[key], min: 0, ariaLabel: label });
    return { key, input, node: el("div", { className: "row" }, el("span", { className: "name", textContent: label }),
      el("span", { className: "value" }, input), el("small", { className: "muted", textContent: help })) };
  };
  const fields = [number("rotate_days", "Antigüedad máxima (días)", "0 = desactivada. Avisa si el valor lleva tanto sin cambiar; cada secreto puede fijar la suya"),
    number("warn_days", "Aviso de caducidad (días)", "0 = desactivado. Solo afecta a secretos con fecha de caducidad"),
    number("unused_days", "Sin uso (días)", "0 = desactivado. Secretos que nadie lee"),
    number("backup_days", "Copia máxima (días)", "0 = desactivado. Antigüedad aceptable de la última copia")];
  const description = el("input", { type: "checkbox", checked: policy.require_description });
  const groups = ["critical", "warning", "info"].map((severity) => [severity, findings.filter((f) => f.severity === severity)]);
  main.replaceChildren(
    el("div", { className: "card" }, el("h3", { textContent: "Políticas" }),
      el("p", { className: "muted", textContent: "Solo avisan: el vault no rota ni bloquea nada, y cambiar un valor aquí no lo cambia en la app o servicio al que pertenece (hay que hacerlo también allí). Lo que está a 0 no se aplica." }),
      ...fields.map((f) => f.node),
      el("label", {}, description, " Exigir descripción en todos los secretos"),
      el("p", {}, button("Guardar políticas", async () => {
        await api("PUT", "governance", { ...Object.fromEntries(fields.map((f) => [f.key, Number(f.input.value)])),
          require_description: description.checked });
        await showGovernance();
        say("Políticas guardadas");
      }, "primary"))),
    el("h3", { textContent: findings.length ? `Hallazgos (${findings.length})` : "Hallazgos" }),
    findings.length ? "" : el("p", { textContent: "✓ Todo cumple las políticas." }),
    ...groups.filter(([, list]) => list.length).map(([severity, list]) => el("div", { className: "card" },
      el("h3", { className: SEVERITY[severity][1], textContent: `${SEVERITY[severity][0]} (${list.length})` }),
      ...list.map((f) => el("div", { className: "row" },
        el("span", { className: "value" }, el("strong", { textContent: f.title }), el("br"),
          el("small", { className: "muted", textContent: f.detail })),
        f.target ? button("Abrir", () => show(f.view, f.target)) : button("Ir", () => show(f.view)))))));
}

// ---------- personal ----------

const passwordInput = (placeholder) => el("input", { type: "password", placeholder, ariaLabel: placeholder, autocomplete: "new-password" });

async function showPersonal(selected) {
  const status = await api("GET", "personal");
  if (!status.exists) return personalSetup();
  if (!status.unlocked) return personalLocked();
  let entries;
  try {
    entries = (await api("GET", "personal/entries")).entries;
  } catch (error) {
    return personalLocked();
  }
  const detail = el("section");
  const list = el("div", { className: "list" });
  const filter = el("input", { placeholder: "Buscar…", ariaLabel: "Buscar" });
  const paint = () => {
    const needle = filter.value.toLowerCase();
    const shown = entries.filter((e) => `${e.title} ${e.username} ${e.url} ${e.folder}`.toLowerCase().includes(needle));
    list.replaceChildren(...shown.map((e) => {
      const item = button("", () => openPersonal(detail, e.id), e.id === selected ? "active" : "");
      item.append(el("div", { textContent: e.title }),
        el("small", { className: "muted", textContent: [e.folder, e.username].filter(Boolean).join(" · ") }));
      return item;
    }));
    if (!shown.length) list.append(el("p", { className: "muted", textContent: entries.length ? "Nada coincide." : "Todavía no hay nada." }));
  };
  filter.oninput = paint;
  paint();
  renderSplit(el("div", { className: "split" },
    el("aside", {}, el("div", { className: "row" }, button("Nueva entrada", () => editPersonal(detail), "primary"),
      button("Cerrar sección", async () => { await api("POST", "personal/lock", {}); personalLocked(); })),
      el("p", {}, filter), list),
    detail));
  detail.append(el("p", { className: "muted", textContent:
    `Tus contraseñas personales. Ninguna app tiene acceso. Se cierra sola tras ${status.idle_minutes} minutos sin usarla.` }));
  if (selected) await openPersonal(detail, selected);
}

function copyButton(text) {
  return button("Copiar", async () => {
    await navigator.clipboard.writeText(text);
    setTimeout(() => navigator.clipboard.writeText("").catch(() => {}), 30000);
    say("Copiado. El portapapeles se vacía en 30 segundos.");
  });
}

async function openPersonal(detail, id) {
  const entry = await api("POST", "personal/reveal", { id });
  const row = (label, text, hidden) => {
    if (!text) return "";
    const value = el("code", { textContent: hidden ? "••••••••" : text });
    return el("div", { className: "row" }, el("span", { className: "name", textContent: label }),
      el("span", { className: "value" }, value),
      hidden ? button("Mostrar", () => { value.textContent = value.textContent === "••••••••" ? text : "••••••••"; }) : "",
      copyButton(text));
  };
  detail.replaceChildren(
    el("h2", { textContent: entry.title }),
    entry.folder ? el("p", { className: "muted", textContent: entry.folder }) : "",
    row("Usuario", entry.username), row("Contraseña", entry.password, true), row("Dirección", entry.url),
    entry.notes ? el("div", {}, el("h3", { textContent: "Notas" }), el("pre", { textContent: entry.notes })) : "",
    el("div", { className: "row" },
      button("Editar", () => editPersonal(detail, entry)),
      confirmButton("Eliminar", async () => { await api("POST", "personal/delete", { id }); await showPersonal(); })));
}

function editPersonal(detail, entry = {}) {
  const input = (key, placeholder) => el("input", { value: entry[key] || "", placeholder, ariaLabel: placeholder, autocomplete: "off" });
  const title = input("title", "Nombre (p. ej. Banco, correo, wifi de casa)");
  const folder = input("folder", "Carpeta (opcional)");
  const username = input("username", "Usuario");
  const url = input("url", "Dirección web (opcional)");
  const password = passwordInput("Contraseña o PIN");
  password.value = entry.password || "";
  const notes = el("textarea", { value: entry.notes || "", placeholder: "Notas", ariaLabel: "Notas", rows: 4 });
  const panel = generatorPanel((generated) => { password.value = generated; });
  detail.replaceChildren(
    el("h2", { textContent: entry.id ? `Editar ${entry.title}` : "Nueva entrada" }),
    el("p", {}, title), el("p", {}, folder), el("p", {}, username),
    el("div", { className: "row" }, el("span", { className: "value" }, password),
      button("Ver", () => { password.type = password.type === "password" ? "text" : "password"; }),
      button("Generar", () => { panel.hidden = !panel.hidden; if (!panel.hidden) panel.refresh(); })),
    panel, el("p", {}, url), el("p", {}, notes),
    el("div", { className: "row" },
      button("Guardar", async () => {
        const saved = await api("PUT", "personal/entry", { id: entry.id || "", title: title.value, folder: folder.value,
          username: username.value, password: password.value, url: url.value, notes: notes.value });
        await showPersonal(saved.id);
        say("Guardado");
      }, "primary"),
      button("Cancelar", () => showPersonal(entry.id))));
}

function personalForm(title, intro, fields, label, submit, extra = "") {
  const form = el("form", { className: "login" }, el("h2", { textContent: title }), el("p", { className: "muted", textContent: intro }),
    ...fields.map((f) => el("p", {}, f)), el("button", { type: "submit", className: "primary", textContent: label }), extra);
  form.onsubmit = async (event) => {
    event.preventDefault();
    say("");
    try { await submit(); } catch (error) { say(error.message, true); }
  };
  main.replaceChildren(form);
}

function twice(first, second) {
  if (first.value !== second.value) throw new Error("las dos contraseñas no coinciden");
  return first.value;
}

function personalSetup() {
  const first = passwordInput("Contraseña personal"), second = passwordInput("Repítela");
  personalForm("Crear tu sección personal",
    "Elige una contraseña distinta de la de la web. No se guarda en ningún sitio: sin ella (o sin el código de recuperación) nadie puede leer lo que metas aquí.",
    [first, second], "Crear", async () => {
      const { recovery } = await api("POST", "personal/setup", { password: twice(first, second) });
      main.replaceChildren(el("div", { className: "login" },
        el("h2", { textContent: "Apunta este código de recuperación" }),
        el("p", { textContent: "Solo se muestra ahora. Guárdalo fuera de este PC: sirve para poner una contraseña nueva si la olvidas." }),
        el("p", {}, el("code", { textContent: recovery })),
        button("Ya lo he apuntado", () => showPersonal(), "primary")));
    });
}

function personalLocked() {
  const password = passwordInput("Contraseña personal");
  personalForm("Sección personal cerrada", "Escribe tu contraseña personal.", [password], "Abrir", async () => {
    await api("POST", "personal/unlock", { password: password.value });
    await showPersonal();
  }, el("p", {}, button("He olvidado la contraseña", personalRecover)));
  password.focus();
}

function personalRecover() {
  const code = el("input", { placeholder: "Código de recuperación", ariaLabel: "Código de recuperación", autocomplete: "off" });
  const first = passwordInput("Contraseña nueva"), second = passwordInput("Repítela");
  personalForm("Recuperar el acceso", "Con el código que apuntaste al crearla puedes poner una contraseña nueva.",
    [code, first, second], "Cambiar contraseña", async () => {
      await api("POST", "personal/recover", { code: code.value, password: twice(first, second) });
      await showPersonal();
    });
}

const views = { panel: () => showDashboard(), secrets: (target) => showSecrets(target), apps: (target) => showApps(target),
  policies: (target) => showPolicies(target),
  personal: () => showPersonal(),
  governance: () => showGovernance(), audit: showAudit };

async function show(name, target) {
  view = name;
  for (const node of document.querySelectorAll("nav button")) node.classList.toggle("active", node.dataset.view === view);
  await views[view](target);
}

async function start() {
  const code = new URLSearchParams(location.hash.slice(1)).get("code");
  if (code) {
    history.replaceState(null, "", "/");
    token = "";
    token = (await api("POST", "session", { code })).token;
    sessionStorage.setItem("session", token);
  }
  if (!token) return signedOut();
  await enter();
}

async function enter() {
  for (const node of document.querySelectorAll("nav, #backup, #logout")) node.hidden = false;
  await show(view);
}

for (const node of document.querySelectorAll("nav button")) {
  node.onclick = () => { say(""); show(node.dataset.view, undefined).catch((e) => say(e.message, true)); };
}
document.getElementById("backup").onclick = () =>
  api("POST", "backup").then((r) => say(`Copia creada: ${r.file}`)).catch((e) => say(e.message, true));
document.getElementById("logout").onclick = () => api("POST", "logout").catch(() => {}).then(signedOut);
window.addEventListener("hashchange", () => start().catch((e) => say(e.message, true)));

start().catch((error) => { if (!token) signedOut(); say(error.message, true); });
