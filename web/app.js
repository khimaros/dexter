// the page's side of the work: read what the person pointed at, hand the bytes
// to wasm, and offer back what came out. the only thing fetched from anywhere is
// the apk the config named

import { read, share } from "./fragment.js";
import init, { apk_url, extract, metadata_url, plan, qr, template } from "./pkg/dexter_web.js";

const form = document.getElementById("run");
const config = document.getElementById("config");
const configText = document.getElementById("config-text");
const configBadge = document.getElementById("config-badge");
const configEditor = document.getElementById("config-editor");
const toggleEdit = document.getElementById("toggle-edit");
const sharedError = document.getElementById("shared-error");
const sharing = document.getElementById("sharing");
const apk = document.getElementById("apk");
const apkCard = document.getElementById("apk-card");
const apkUrlView = document.getElementById("apk-url-view");
const apkUrlLabel = document.getElementById("apk-url-label");
const apkUrlText = document.getElementById("apk-url-text");
const apkDropView = document.getElementById("apk-drop-view");
const dropApkTitle = document.getElementById("drop-apk-title");
const dropApkSub = document.getElementById("drop-apk-sub");
const apkRerun = document.getElementById("apk-rerun");
const apkCors = document.getElementById("apk-cors");
const corsTitle = document.getElementById("cors-title");
const corsStep1 = document.getElementById("cors-step1");
const corsDownload = document.getElementById("cors-download");
const corsUrl = document.getElementById("cors-url");
const dropCorsTitle = document.getElementById("drop-cors-title");
const modeSummary = document.getElementById("mode-summary");
const fetching = document.getElementById("fetching");
const made = document.getElementById("made");
const madeTitle = document.getElementById("made-title");
const madeBadge = document.getElementById("made-badge");
const files = document.getElementById("files");
const logDetails = document.getElementById("log-details");
const logSummary = document.getElementById("log-summary");
const log = document.getElementById("log");

let offered = [];
let pickedFile = null;
let configSource = "";

await init();

function defaultApk(text) {
  if (!text.trim()) return null;
  try {
    const named = metadata_url(text);
    if (named && /^https?:\/\//i.test(named)) return { kind: "metadata", url: named };
    const at = apk_url(text);
    if (at && /^https?:\/\//i.test(at)) return { kind: "url", url: at };
  } catch {
    return null;
  }
  return null;
}

function fileNameOf(at) {
  try {
    const last = new URL(at).pathname.split("/").filter(Boolean).pop();
    if (last) return last;
  } catch {
    // fall through
  }
  return "base.apk";
}

function hostOf(at) {
  try {
    return new URL(at).host || at;
  } catch {
    return at;
  }
}

function setBadge(el, text, kind = "") {
  el.textContent = text;
  el.className = kind ? `pill ${kind}` : "pill";
}

function refreshView() {
  const hasConfig = Boolean(configText.value.trim());
  if (!hasConfig) {
    setBadge(configBadge, "no config loaded", "muted");
  } else if (configSource) {
    setBadge(configBadge, configSource);
  } else {
    setBadge(configBadge, "config ready");
  }
  toggleEdit.textContent = configEditor.hidden ? "edit config" : "hide config";

  const found = defaultApk(configText.value);
  const showUrl = Boolean(found && !pickedFile);
  apkUrlView.hidden = !showUrl;
  apkDropView.hidden = showUrl;
  if (showUrl) {
    apkUrlLabel.textContent = found.kind === "metadata" ? "signed metadata" : "config URL";
    apkUrlText.textContent = found.url;
  } else if (pickedFile) {
    dropApkTitle.textContent = `selected: ${pickedFile.name}`;
    dropApkSub.textContent = "drop or click to choose a different APK";
    apkRerun.hidden = false;
  } else {
    dropApkTitle.textContent = "drop an APK file here or click to choose";
    dropApkSub.textContent = "extraction runs automatically once selected";
    apkRerun.hidden = true;
  }
}

function showCorsRecovery(url, kind) {
  const name = fileNameOf(url);
  apkCard.hidden = true;
  apkCors.hidden = false;
  made.hidden = true;
  corsTitle.textContent = `automatic download blocked by ${hostOf(url)}`;
  corsStep1.textContent = kind === "metadata"
    ? "open the repository and download the APK"
    : "download the APK to this device";
  corsDownload.href = url;
  corsDownload.textContent = kind === "metadata" ? "open metadata URL" : `download ${name}`;
  if (kind === "url") corsDownload.download = name;
  else corsDownload.removeAttribute("download");
  corsUrl.textContent = url;
  dropCorsTitle.textContent = `drop ${name} here or click to choose`;
}

function hideCorsRecovery() {
  apkCors.hidden = true;
  apkCard.hidden = false;
}

// a link may carry its own config, apk url and digest included, which is
// everything a qr code on a screen can hold. filling the form is all it does:
// nothing runs by itself, since a run fetches an apk and that is worth one look
try {
  const carried = await read(location.hash);
  if (carried?.config) {
    configText.value = carried.config;
    configSource = "config loaded from link";
    configEditor.hidden = true;
  }
} catch (why) {
  sharedError.hidden = false;
  sharedError.textContent = `could not read shared link: ${why.message || why}`;
}
refreshView();

toggleEdit.addEventListener("click", () => {
  configEditor.hidden = !configEditor.hidden;
  refreshView();
});

document.getElementById("pick-config").addEventListener("click", () => config.click());
document.getElementById("template").addEventListener("click", () => {
  configText.value = template();
  configSource = "template loaded";
  hideCorsRecovery();
  refreshView();
});

config.addEventListener("change", async () => {
  const given = config.files[0];
  if (!given) return;
  configText.value = await given.text();
  configSource = `config: ${given.name}`;
  hideCorsRecovery();
  refreshView();
});

configText.addEventListener("input", () => {
  configSource = "";
  hideCorsRecovery();
  refreshView();
});

function wireDropzone(zone) {
  zone.addEventListener("click", () => apk.click());
  zone.addEventListener("keydown", (event) => {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      apk.click();
    }
  });
  zone.addEventListener("dragover", (event) => {
    event.preventDefault();
    zone.classList.add("dragging");
  });
  zone.addEventListener("dragleave", () => zone.classList.remove("dragging"));
  zone.addEventListener("drop", (event) => {
    event.preventDefault();
    zone.classList.remove("dragging");
    const file = event.dataTransfer?.files?.[0];
    if (file) chooseApk(file);
  });
}

wireDropzone(document.getElementById("drop-apk"));
wireDropzone(document.getElementById("drop-cors"));
document.getElementById("btn-pick-alt").addEventListener("click", () => apk.click());
document.getElementById("btn-clear-apk").addEventListener("click", () => {
  pickedFile = null;
  apk.value = "";
  refreshView();
});
document.getElementById("cors-dismiss").addEventListener("click", hideCorsRecovery);

apk.addEventListener("change", () => {
  if (apk.files[0]) chooseApk(apk.files[0]);
});

function chooseApk(file) {
  pickedFile = file;
  hideCorsRecovery();
  refreshView();
  work();
}

for (const radio of form.elements.ask) {
  radio.addEventListener("change", () => {
    const labels = { "": "extract", certs: "list certificates", arrays: "list byte arrays" };
    modeSummary.textContent = `advanced (mode: ${labels[form.elements.ask.value] || "extract"})`;
  });
}

// a link to this page with the config it holds now, and its qr code, so a phone
// can be pointed at the same run. an apk picked off a disk cannot go along
document.getElementById("share").addEventListener("click", async () => {
  if (!sharing.hidden) {
    sharing.hidden = true;
    return;
  }
  const link = await share(location.href, { config: configText.value });
  history.replaceState(null, "", link);
  sharing.hidden = false;
  const shown = document.getElementById("share-link");
  shown.href = shown.textContent = link;
  document.getElementById("copy-status").textContent = "";
  const code = document.getElementById("share-qr");
  const note = document.getElementById("share-note");
  note.textContent = pickedFile
    ? "picked APK files are not included in the link; set [apk] path to a URL to share one."
    : "";
  try {
    code.innerHTML = qr(new TextEncoder().encode(link));
  } catch (why) {
    code.innerHTML = "";
    note.textContent = `could not draw QR code: ${why.message || why}`;
  }
});

document.getElementById("copy-share").addEventListener("click", async () => {
  const link = document.getElementById("share-link").href;
  const status = document.getElementById("copy-status");
  try {
    await navigator.clipboard.writeText(link);
    status.textContent = "copied";
  } catch {
    status.textContent = "copy from the link below";
  }
});

form.addEventListener("submit", (event) => {
  event.preventDefault();
  work();
});

async function work() {
  for (const blob of offered) URL.revokeObjectURL(blob);
  offered = [];
  files.replaceChildren();
  const mode = form.elements.ask.value || null;
  made.hidden = false;
  madeTitle.textContent = mode ? "output" : "extracted files";
  madeBadge.hidden = true;
  log.textContent = "reading the APK...";
  logSummary.textContent = "log";
  logDetails.open = true;

  try {
    const text = configText.value;
    const asked = await source(text);
    const answer = JSON.parse(extract(text, asked.name, asked.bytes, asked.wanted, mode));
    const lines = answer.log.trim() ? answer.log.trim().split("\n").length : 0;
    log.textContent = answer.log || "(empty)";
    logSummary.textContent = `log (${lines} line${lines === 1 ? "" : "s"})`;
    offer(answer.files, Boolean(mode));
  } catch (why) {
    if (why?.cors) {
      showCorsRecovery(why.url, why.kind);
      return;
    }
    madeBadge.hidden = false;
    setBadge(madeBadge, "error", "secret");
    log.textContent = why?.message || String(why);
    logSummary.textContent = "log";
    logDetails.open = true;
  }
}

// where the apk comes from, as the command line has it: a file picked wins, as
// --apk does, then the repository's signed metadata, then a url as [apk] path
async function source(text) {
  if (pickedFile) {
    return { name: pickedFile.name, bytes: new Uint8Array(await pickedFile.arrayBuffer()), wanted: "" };
  }
  const named = metadata_url(text);
  if (named) {
    const wanted = plan(text, await take(named, "metadata"));
    if (!wanted) throw new Error("the metadata has nothing for this config's package");
    return await download(JSON.parse(wanted).url, wanted);
  }
  const at = apk_url(text);
  if (!at) throw new Error("pick an APK file, or name its URL as [apk] path in the config");
  return await download(at, "");
}

async function download(at, wanted) {
  const bytes = await take(at, "url");
  return { name: fileNameOf(at), bytes, wanted };
}

// a browser reads another site's file only if that site sends a CORS header,
// and throws a generic TypeError when it does not
async function take(at, kind) {
  fetching.hidden = false;
  try {
    const answer = await fetch(at).catch(() => {
      const err = new Error(`${at}: blocked by CORS or network error`);
      err.cors = true;
      err.url = at;
      err.kind = kind;
      throw err;
    });
    if (!answer.ok) throw new Error(`${at}: ${answer.status} ${answer.statusText}`);
    return new Uint8Array(await answer.arrayBuffer());
  } finally {
    fetching.hidden = true;
  }
}

function offer(list, isDump) {
  if (isDump) {
    madeBadge.hidden = true;
    logDetails.open = true;
    return;
  }
  if (!list.length) {
    madeBadge.hidden = false;
    setBadge(madeBadge, "0 files", "muted");
    logDetails.open = true;
    return;
  }
  madeBadge.hidden = false;
  setBadge(madeBadge, `${list.length} file${list.length === 1 ? "" : "s"} ready`);
  logDetails.open = false;

  for (const one of list) {
    const bytes = Uint8Array.from(atob(one.bytes), (each) => each.charCodeAt(0));
    const blob = URL.createObjectURL(new Blob([bytes], { type: "application/octet-stream" }));
    offered.push(blob);

    const row = document.createElement("div");
    row.className = "file-row";

    const info = document.createElement("div");
    const name = document.createElement("strong");
    name.className = "mono";
    name.textContent = one.name;
    info.appendChild(name);
    if (one.secret) {
      const tag = document.createElement("span");
      tag.className = "pill secret";
      tag.textContent = "private key";
      info.append(" ", tag);
    }

    const actions = document.createElement("div");
    actions.className = "row";
    const save = document.createElement("a");
    save.className = "btn small";
    save.href = blob;
    save.download = one.name;
    save.textContent = "save";
    const qrBtn = document.createElement("button");
    qrBtn.type = "button";
    qrBtn.className = "btn small";
    qrBtn.textContent = "show QR";
    actions.append(save, qrBtn);
    row.append(info, actions);

    const qrHolder = document.createElement("div");
    qrHolder.className = "file-qr";
    qrHolder.hidden = true;
    if (one.secret) {
      const warn = document.createElement("p");
      warn.className = "warn-text";
      warn.textContent = "warning: this QR code contains the private key itself. keep off shared screens.";
      qrHolder.appendChild(warn);
    }
    try {
      const box = document.createElement("div");
      box.className = "qr-box";
      box.innerHTML = qr(bytes);
      qrHolder.appendChild(box);
    } catch (why) {
      const none = document.createElement("p");
      none.className = "note";
      none.textContent = `could not draw QR code: ${why.message || why}`;
      qrHolder.appendChild(none);
    }

    qrBtn.addEventListener("click", () => {
      qrHolder.hidden = !qrHolder.hidden;
      qrBtn.textContent = qrHolder.hidden ? "show QR" : "hide QR";
    });

    files.append(row, qrHolder);
  }
}
