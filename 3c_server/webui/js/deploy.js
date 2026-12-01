/* deploy.js — 参数中心 / 证书 / 一键构建（附加模块，不修改 app.js）
   依赖：main.css + deploy.css + app.js（复用 toast / switchTab / .tab 绑定） */
"use strict";
(function () {
  var TOKEN_KEY = "wraith-admin-token";

  function q(sel) { return document.querySelector(sel); }
  function qa(sel) { return Array.prototype.slice.call(document.querySelectorAll(sel)); }
  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }
  function toast2(msg, lv) {
    if (typeof window.toast === "function") window.toast(msg, lv || "info");
    else console.log("[" + (lv || "info") + "] " + msg);
  }
  function adminToken() { return localStorage.getItem(TOKEN_KEY) || ""; }
  function setAdminToken(t) { localStorage.setItem(TOKEN_KEY, t || ""); }

  function withToken(url) {
    var t = adminToken();
    if (!t) return url;
    return url + (url.indexOf("?") >= 0 ? "&" : "?") + "_t=" + encodeURIComponent(t);
  }

  /* 统一请求：绝对路径、JSON、错误结构化 */
  function req(path, opts) {
    opts = opts || {};
    var init = { method: opts.method || "GET", headers: {} };
    var t = adminToken();
    if (t) init.headers["X-Admin-Token"] = t;
    if (opts.body !== undefined) {
      init.headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(opts.body);
    }
    return fetch(path, init).then(function (r) {
      var ct = r.headers.get("content-type") || "";
      var p = ct.indexOf("application/json") >= 0 ? r.json() : r.text();
      return p.then(function (data) {
        if (r.ok) return data;
        var err = new Error((data && data.error) || ("HTTP " + r.status));
        err.status = r.status;
        err.data = data;
        throw err;
      });
    });
  }

  /* 401 → 要管理令牌；503(admin_disabled) → 只能去服务器上配令牌 */
  function ensureAuth(e) {
    if (!e) return false;
    if (e.status === 503 && e.data && e.data.error === "admin_disabled") {
      toast2("管理接口已禁用：请在服务器 config.json 设置 server.admin_token 后重启，或从服务器本机访问", "err");
      return false;
    }
    if (e.status === 401) {
      var t = window.prompt("需要管理令牌（服务器 config.json 的 server.admin_token）：");
      if (t) {
        setAdminToken(t.trim());
        toast2("令牌已保存，正在重试", "ok");
        return true;
      }
    }
    return false;
  }

  /* ======================= 参数中心 ======================= */
  var DS = { schema: null, params: null, certs: [], job: null, pollTimer: 0, loaded: false };

  function fieldType(t) {
    if (t === "bool") return "checkbox";
    if (t === "int") return "number";
    if (t === "secret") return "password";
    return "text";
  }

  function renderParams() {
    var box = q("#params-groups");
    if (!box || !DS.schema || !DS.params) return;
    var params = DS.params.params || {};
    var flags = DS.params.secret_flags || {};
    var groups = {
      server: "服务端",
      beacon: "beacon 编译（常用）",
      "beacon.exec": "执行模块资源上限（专家，默认已调优）"
    };
    var html = "";
    ["server", "beacon", "beacon.exec"].forEach(function (gid) {
      var fields = DS.schema.fields.filter(function (f) { return f.group === gid; });
      if (!fields.length) return;
      html += '<div class="card"><div class="card-head"><h4>' + esc(groups[gid] || gid) + "</h4></div><div class=\"card-body\"><div class=\"form-grid\">";
      fields.forEach(function (f) {
        var parts = f.key.split(".");
        var val = parts.reduce(function (o, k) { return o == null ? o : o[k]; }, params);
        var isSecret = f.type === "secret";
        var id = "pf-" + f.key.replace(/\./g, "-");
        var hint = f.hint ? '<span class="hint">' + esc(f.hint) + "</span>" : "";
        var setFlag = flags[f.key + "_set"];
        html += '<label class="field" title="' + esc(f.key) + '">';
        html += '<span class="field-label">' + esc(f.label || f.key) +
          (f.affect === "rebind" ? ' <em class="tag-rebind">重绑</em>' : "") + "</span>";
        if (f.type === "bool") {
          html += '<span class="chk"><input type="checkbox" data-key="' + esc(f.key) + '" id="' + id + '"' +
            (val ? " checked" : "") + "> <label for=\"" + id + "\">启用</label></span>";
        } else if (f.type === "enum") {
          html += '<select class="input" data-key="' + esc(f.key) + '" id="' + id + '">';
          (f.choices || []).forEach(function (c) {
            html += '<option value="' + esc(c) + '"' + (c === val ? " selected" : "") + ">" + esc(c) + "</option>";
          });
          html += "</select>";
        } else if (f.type === "tristate") {
          html += '<select class="input" data-key="' + esc(f.key) + '" data-tristate="1" id="' + id + '">';
          [["", "跟随服务端"], ["true", "启用"], ["false", "禁用"]].forEach(function (o) {
            var sel = (o[0] === "" && val == null) || (o[0] === "true" && val === true) || (o[0] === "false" && val === false);
            html += '<option value="' + o[0] + '"' + (sel ? " selected" : "") + ">" + o[1] + "</option>";
          });
          html += "</select>";
        } else {
          html += '<input class="input" data-key="' + esc(f.key) + '" id="' + id + '" type="' + fieldType(f.type) + '"' +
            ' value="' + esc(isSecret ? "" : (val == null ? "" : val)) + '"' +
            (isSecret ? ' placeholder="' + (setFlag ? "已设置，留空不修改" : "未设置") + '"' : "") +
            (f.type === "int" ? ' min="' + (f.min == null ? "" : f.min) + '" max="' + (f.max == null ? "" : f.max) + '"' : "") +
            ">";
          if (isSecret && f.key === "server.salt") {
            html += '<button class="btn btn-ghost btn-sm" type="button" data-act="rotatesalt">随机生成</button>';
          }
        }
        html += hint + "</label>";
      });
      html += "</div></div></div>";
    });
    box.innerHTML = html;
    q("#params-kdf").textContent = "kdf_fp " + ((DS.params.kdf_fp) || "-");
    q("#params-kdf").className = "badge " + (DS.params.kdf_fp ? "badge-ok" : "badge-warn");
    q("#build-kdf").textContent = "kdf_fp " + ((DS.params.kdf_fp) || "-");
  }

  function loadParams() {
    return req("/api/params").then(function (d) {
      DS.params = d;
      renderParams();
    }).catch(function (e) {
      if (ensureAuth(e)) return loadParams();
      toast2("读取参数失败: " + e.message, "err");
      throw e;
    });
  }

  function collectPatch() {
    var patch = {};
    qa("#params-groups [data-key]").forEach(function (el) {
      var key = el.dataset.key;
      var v;
      if (el.type === "checkbox") v = el.checked;
      else if (el.dataset.tristate) {
        if (el.value === "") return;
        v = el.value === "true";
      } else if (el.type === "number") v = el.value === "" ? null : parseInt(el.value, 10);
      else v = el.value;
      if (v === null) return;
      var segs = key.split(".");
      var cur = patch;
      for (var i = 0; i < segs.length - 1; i++) { cur[segs[i]] = cur[segs[i]] || {}; cur = cur[segs[i]]; }
      cur[segs[segs.length - 1]] = v;
    });
    return patch;
  }

  function showFieldErrors(errs) {
    var el = q("#param-errors");
    if (!errs || !errs.length) { el.hidden = true; return; }
    el.hidden = false;
    el.innerHTML = errs.map(function (e) {
      return "<div>" + esc(e.field) + "：" + esc(e.msg) + "</div>";
    }).join("");
  }

  function saveParams() {
    var patch = collectPatch();
    req("/api/params", { method: "PUT", body: { params: patch } }).then(function (r) {
      showFieldErrors([]);
      if (r.rebind) {
        toast2("参数已保存，正在重绑监听（连接会瞬断）…", "warn");
        setTimeout(function () { refreshAll(); }, 2500);
      } else {
        toast2("参数已保存（热生效，不影响在线 agent）", "ok");
        loadParams();
      }
      var st = q("#params-kdf");
      if (r.kdf_fp) st.textContent = "kdf_fp " + r.kdf_fp;
    }).catch(function (e) {
      if (ensureAuth(e)) return;
      if (e.data && e.data.fields) showFieldErrors(e.data.fields);
      toast2("保存失败: " + e.message, "err");
    });
  }

  /* ======================= 证书 ======================= */
  function loadCerts() {
    return req("/api/tls/certs").then(function (d) {
      DS.certs = d.certs || [];
      var body = q("#cert-body");
      if (!DS.certs.length) {
        body.innerHTML = '<tr><td colspan="5" class="muted">暂无证书。填 IP 后点「生成证书」。</td></tr>';
        return;
      }
      body.innerHTML = DS.certs.map(function (c) {
        return "<tr>" +
          "<td class=\"mono\">" + esc(c.id) + (c.active ? ' <span class="badge badge-ok">使用中</span>' : "") + "</td>" +
          "<td>" + esc(c.cn) + "</td>" +
          "<td class=\"mono\">" + esc(c.not_after) + "</td>" +
          "<td class=\"mono\">" + esc((c.sha256 || "").slice(0, 16)) + "…</td>" +
          "<td>" +
          '<a class="btn btn-ghost btn-sm" href="' + esc(withToken("/api/tls/certs/" + c.id + "/cert.pem")) + '" download>下载</a> ' +
          '<button class="btn btn-ghost btn-sm" data-cert-activate="' + esc(c.id) + '">设为默认</button> ' +
          '<button class="btn btn-danger btn-sm" data-cert-del="' + esc(c.id) + '">删除</button>' +
          "</td></tr>";
      }).join("");
    }).catch(function (e) {
      if (ensureAuth(e)) return loadCerts();
      toast2("读取证书失败: " + e.message, "err");
    });
  }

  function genCert() {
    var ip = q("#cert-ip").value.trim();
    if (!ip) return toast2("请填写绑定 IP", "warn");
    var body = {
      ip: ip,
      cn: q("#cert-cn").value.trim(),
      bits: parseInt(q("#cert-bits").value, 10),
      days: parseInt(q("#cert-days").value, 10) || 365
    };
    var btn = q("#btn-cert-gen");
    btn.disabled = true;
    req("/api/tls/certs", { method: "POST", body: body }).then(function (d) {
      toast2("证书已生成: " + d.cert.id, "ok");
      q("#b-pin").value = d.cert.sha256 || "";
      loadCerts();
    }).catch(function (e) {
      if (ensureAuth(e)) return;
      toast2("生成失败: " + ((e.data && e.data.detail) || e.message), "err");
    }).then(function () { btn.disabled = false; });
  }

  function activateCert(cid) {
    req("/api/tls/certs/" + encodeURIComponent(cid) + "/activate", { method: "POST", body: {} })
      .then(function () {
        toast2("证书已激活，正在重绑 TLS…", "warn");
        setTimeout(refreshAll, 2500);
      })
      .catch(function (e) { if (!ensureAuth(e)) toast2("激活失败: " + e.message, "err"); });
  }

  function delCert(cid) {
    if (!window.confirm("删除证书 " + cid + " ?")) return;
    req("/api/tls/certs/" + encodeURIComponent(cid), { method: "DELETE" })
      .then(function () { loadCerts(); toast2("已删除", "ok"); })
      .catch(function (e) { if (!ensureAuth(e)) toast2("删除失败: " + e.message, "err"); });
  }

  /* ======================= 构建 ======================= */
  function fillBuild() {
    if (!DS.params) return;
    var b = DS.params.resolved_beacon || {};
    q("#b-front").value = b.front_host || "";
    q("#b-port").value = b.c2_port || "";
    q("#b-sni").value = b.sni_host || "";
    q("#b-path").value = b.front_path || "/api/v1/stream";
    q("#b-tls").checked = !!b.tls;
    q("#b-proc").value = b.proc_mask || "cache-updater";
    q("#b-follow-token").checked = true;
    q("#b-follow-salt").checked = true;
    q("#b-token").disabled = true;
    q("#b-salt").disabled = true;
    var caps = DS.caps || {};
    var hint = [];
    if (caps.features && !caps.features.build) hint.push("⚠ 服务器缺少 gcc 或源码，构建不可用");
    if (caps.tools && caps.tools.src_exists === false) hint.push("⚠ 源码不存在: " + caps.tools.src);
    if (b.kdf_fp) hint.push("kdf_fp " + b.kdf_fp);
    q("#build-hint").textContent = hint.join(" · ");
  }

  function submitBuild() {
    var b = {
      front_host: q("#b-front").value.trim(),
      sni_host: q("#b-sni").value.trim(),
      front_path: q("#b-path").value,
      c2_port: parseInt(q("#b-port").value, 10) || 0,
      tls: q("#b-tls").checked,
      proc_mask: q("#b-proc").value.trim() || "cache-updater",
      cert_pin: q("#b-pin").value.trim()
    };
    if (!q("#b-follow-token").checked) b.token = q("#b-token").value.trim();
    if (!q("#b-follow-salt").checked) b.salt = q("#b-salt").value.trim();

    var btn = q("#btn-build");
    btn.disabled = true;
    req("/api/build", { method: "POST", body: { params: b, out_name: q("#b-out").value.trim() || "beacon" } })
      .then(function (d) {
        DS.job = d.job;
        renderJob(true);
        pollJob();
      })
      .catch(function (e) {
        if (ensureAuth(e)) return;
        var t = e.message;
        if (e.data && e.data.fields) t += "：" + e.data.fields.map(function (f) { return f.field + " " + f.msg; }).join("; ");
        if (e.data && e.data.detail) t += "：" + e.data.detail;
        toast2("构建失败: " + t, "err");
      })
      .then(function () { btn.disabled = false; });
  }

  function renderJob(showCard) {
    var j = DS.job;
    if (!j) return;
    if (showCard) q("#build-job-card").hidden = false;
    var stateEl = q("#build-job-state");
    var map = { queued: ["排队中", "badge-warn"], running: ["编译中", "badge-warn"],
                ok: ["成功", "badge-ok"], failed: ["失败", "badge-err"],
                timeout: ["超时", "badge-err"], canceled: ["已取消", "badge-err"] };
    var m = map[j.status] || ["?", "badge"];
    stateEl.textContent = m[0];
    stateEl.className = "badge " + m[1];
    q("#build-job-title").textContent = "构建 " + j.id + " · " + (j.params ? (j.params.front_host + ":" + j.params.c2_port) : "");
    q("#build-log").textContent = j.log || "(等待输出…)";
    q("#build-log").scrollTop = q("#build-log").scrollHeight;
    var bar = q("#build-progress");
    if (j.status === "running" || j.status === "queued") { bar.style.width = "55%"; bar.className = "progress-bar run"; }
    else if (j.status === "ok") { bar.style.width = "100%"; bar.className = "progress-bar done"; }
    else { bar.style.width = "100%"; bar.className = "progress-bar fail"; }
    var actions = q("#build-actions");
    if (j.status === "ok") {
      actions.hidden = false;
      var a = q("#build-download");
      a.href = withToken("/api/build/" + encodeURIComponent(j.id) + "/artifact");
      a.setAttribute("download", "beacon");
      q("#build-hint").textContent = "sha256 " + j.sha256 + " · " + j.size + " B · kdf_fp " + j.kdf_fp;
    } else {
      actions.hidden = true;
    }
  }

  function pollJob() {
    if (!DS.job) return;
    clearTimeout(DS.pollTimer);
    var running = DS.job.status === "queued" || DS.job.status === "running";
    if (!running) return;
    DS.pollTimer = setTimeout(function () {
      req("/api/build/" + encodeURIComponent(DS.job.id)).then(function (d) {
        DS.job = d.job;
        renderJob(false);
        pollJob();
      }).catch(function (e) {
        if (!ensureAuth(e)) toast2("查询构建失败: " + e.message, "err");
      });
    }, 1000);
  }

  function copyCmd() {
    if (!DS.job) return;
    var cmd = DS.job.argv.map(function (a) {
      return /[\s"']/.test(a) ? "'" + a.replace(/'/g, "'\\''") + "'" : a;
    }).join(" ");
    var safe = cmd.replace(/-DAUTH_TOKEN="[^"]*"/g, '-DAUTH_TOKEN="***"')
                   .replace(/-DKEY_SEED="[^"]*"/g, '-DKEY_SEED="***"')
                   .replace(/-DSALT_HOST="[^"]*"/g, '-DSALT_HOST="***"');
    if (navigator.clipboard) navigator.clipboard.writeText(safe);
    toast2("gcc 命令已复制（密钥已打码）", "ok");
  }

  /* ======================= 装配 ======================= */
  function refreshAll() {
    return Promise.all([
      loadParams().catch(function () {}),
      loadCerts()
    ]).then(fillBuild);
  }

  function bootParams() {
    if (DS.loaded) return;
    DS.loaded = true;
    Promise.all([
      req("/api/capabilities").then(function (d) { DS.caps = d; }).catch(function () { DS.caps = {}; }),
      req("/api/params/schema").then(function (d) { DS.schema = d; })
    ]).then(function () {
      return refreshAll();
    }).catch(function (e) {
      if (ensureAuth(e)) { DS.loaded = false; bootParams(); }
    });
  }

  function bind() {
    var bs = q("#btn-params-save"); if (bs) bs.addEventListener("click", saveParams);
    var br = q("#btn-params-reload"); if (br) br.addEventListener("click", refreshAll);
    var bg = q("#btn-cert-gen"); if (bg) bg.addEventListener("click", genCert);
    var bc = q("#btn-cert-refresh"); if (bc) bc.addEventListener("click", loadCerts);
    var bb = q("#btn-build"); if (bb) bb.addEventListener("click", submitBuild);
    var bcmd = q("#btn-build-cmd"); if (bcmd) bcmd.addEventListener("click", copyCmd);

    qa("[data-tab]").forEach(function (b) {
      var name = b.dataset.tab;
      if (name !== "params" && name !== "build") return;
      b.addEventListener("click", function () {
        bootParams();
        setTimeout(function () { if (name === "build") fillBuild(); }, 300);
      });
    });

    document.addEventListener("click", function (e) {
      var t = e.target;
      if (!t || !t.dataset) return;
      if (t.dataset.act === "rotatesalt") {
        var hex = "";
        var buf = new Uint8Array(16);
        (window.crypto || window.msCrypto).getRandomValues(buf);
        for (var i = 0; i < buf.length; i++) hex += ("0" + buf[i].toString(16)).slice(-2);
        var el = q("#pf-server-salt");
        if (el) { el.value = hex; toast2("已生成随机盐，记得点「保存并应用」", "ok"); }
      }
      if (t.dataset.certActivate) activateCert(t.dataset.certActivate);
      if (t.dataset.certDel) delCert(t.dataset.certDel);
    });

    var ft = q("#b-follow-token");
    if (ft) ft.addEventListener("change", function () { q("#b-token").disabled = ft.checked; });
    var fs = q("#b-follow-salt");
    if (fs) fs.addEventListener("change", function () { q("#b-salt").disabled = fs.checked; });
  }

  /* 让 app.js 的所有 /api 请求带上管理令牌（远程访问时必需） */
  function patchApi() {
    if (typeof window.api !== "function" || window.api.__patched) return;
    var orig = window.api;
    var wrapped = function (path, opts) {
      opts = opts || {};
      opts.headers = Object.assign({}, opts.headers || {});
      var t = adminToken();
      if (t) opts.headers["X-Admin-Token"] = t;
      return orig(path, opts);
    };
    wrapped.__patched = true;
    window.api = wrapped;
  }

  function init() {
    patchApi();
    bind();
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
})();
