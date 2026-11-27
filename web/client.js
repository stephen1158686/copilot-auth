'use strict';
const el = id => document.getElementById(id);
const localKey = document.querySelector('meta[name="local-key"]').content;
let timer = null;
let refreshVersion = 0;
let previousExports = '';
let loginPopup = null;
function finishLoginPopup(url) {
  if (!loginPopup) return;
  if (!loginPopup.closed) {
    if (url) loginPopup.location.replace(url);
    else loginPopup.close();
  }
  loginPopup = null;
}
function message(text, failed = false) {
  const box = el('message');
  box.textContent = text; box.hidden = !text; box.classList.toggle('error', failed);
}
async function api(path, data, headers = {}) {
  const opts = {cache:'no-store', headers:{'X-Local-Key':localKey, ...headers}};
  if (data) {opts.method = 'POST'; opts.headers['Content-Type'] = 'application/json'; opts.body = JSON.stringify(data);}
  const res = await fetch(path, opts); const json = await res.json();
  if (!res.ok) throw new Error(json.error || '请求失败。请刷新页面后重试。');
  return json;
}
function draw(rows) {
  const list = el('list'); list.replaceChildren();
  if (!rows.length) { const node = document.createElement('p'); node.className='empty'; node.textContent='尚未导出 GitHub App 授权文件'; list.append(node); }
  for (const row of rows) {
    const node = document.createElement('div'); node.className='record';
    for (const [type, value] of [['strong',row.login],['small','ID '+row.id+' · '+row.versions+' 个版本'],['code',row.file]]) {
      const item = document.createElement(type); item.textContent=value; node.append(item);
    }
    list.append(node);
  }
}
async function refresh() {
  const version = ++refreshVersion;
  clearTimeout(timer);
  try {
    const info = await api('/api/status');
    if (version !== refreshVersion) return;
    el('app-options').hidden = !info.portable;
    const trace = info.exchange;
    el('exchange').hidden = !info.portable && !trace;
    el('exchange-status').textContent = trace
      ? trace.time + ' · ' + (trace.status === null ? '尚未收到 HTTP 响应' : 'HTTP ' + trace.status) +
        ' · 密钥、授权码和 PKCE 校验值已隐藏。'
      : '从本次服务启动起，尚未记录到 GitHub App 的令牌兑换请求。';
    el('exchange-body').hidden = !trace;
    el('exchange-body').textContent = trace
      ? trace.method + ' ' + trace.url + '\nContent-Type: ' + trace.content_type + '\n\n' + trace.body : '';
    el('download-exchange').hidden = !trace || trace.status === null;
    const currentExports = JSON.stringify(info.exports);
    el('export-label').textContent = info.export_shell + ' 脚本';
    el('windows-export-hint').hidden = info.export_shell !== 'CMD';
    if (info.export_shell === 'Bash') {
      el('export-hint').textContent = '脚本在上方目录运行。项目根目录里的 Shell 脚本可以用 bash "../脚本名.sh" 调用。';
    }
    el('export-folder').textContent = info.export_dir;
    if (currentExports !== previousExports) {
      draw(info.exports);
      previousExports = currentExports;
    }
    const auth = info.auth, pending = auth.state === 'pending';
    el('go').disabled = pending;
    el('app-go').disabled = pending || !info.portable;
    message([auth.message, auth.file].filter(Boolean).join(' '), auth.state === 'error');
    const link = pending && auth.verification_url;
    el('fallback').hidden = !link;
    if (link) el('fallback').href = link;
    else el('fallback').removeAttribute('href');
    if (link) finishLoginPopup(link);
    else if (!pending) finishLoginPopup();
    if (pending || el('exchange').open) timer = setTimeout(refresh, 1000);
  } catch (e) {
    if (version !== refreshVersion) return;
    message(e.message, true);
    timer = setTimeout(refresh, 3000);
  }
}
el('refresh').onclick = refresh;
function openMonitor() {
  if (location.hash === '#access_token') {
    el('exchange').open = true;
    el('app-options').open = true;
  }
}
el('exchange').addEventListener('toggle', refresh);
window.addEventListener('hashchange', openMonitor);
openMonitor();
el('download-exchange').onclick = async () => {
  try {
    const response = await fetch('/api/exchange.saz', {cache:'no-store', headers:{'X-Local-Key':localKey}});
    if (!response.ok) throw new Error('这次会话暂时无法下载，请刷新后重试。');
    const url = URL.createObjectURL(await response.blob());
    const link = document.createElement('a');
    link.href = url;
    link.download = 'github-app-token-exchange.saz';
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch (error) {
    message(error.message, true);
  }
};
async function startLogin(mode) {
  el('go').disabled = true;
  el('app-go').disabled = true;
  // Open synchronously during the click; the CLI URL arrives on a later poll.
  finishLoginPopup();
  loginPopup = window.open('about:blank', '_blank');
  if (loginPopup) {
    loginPopup.opener = null;
    loginPopup.document.title = 'GitHub 授权';
    loginPopup.document.body.textContent = '正在获取 GitHub 授权链接，请稍候…';
  }
  try {
    const started = await api('/api/login', {mode});
    if (started.verification_url) finishLoginPopup(started.verification_url);
    await refresh();
  } catch (e) {
    finishLoginPopup();
    message(e.message, true);
    el('go').disabled = false;
    el('app-go').disabled = el('app-options').hidden;
  }
}
el('go').onclick = () => startLogin('cli');
el('app-go').onclick = () => startLogin('app');

const exportButton = el('export-go');
const exportStatus = el('export-status');
const exportOutput = el('export-output');
let exportKey;
try {
  exportKey = sessionStorage.getItem('copilot-export-key');
} catch (error) {
  // The startup link still works for this page when session storage is unavailable.
}
exportButton.disabled = !exportKey;
el('export-access').hidden = Boolean(exportKey);
function readExportLink() {
  const link = /^#export=([A-Za-z0-9_-]{43})$/.exec(location.hash);
  if (!link) return;
  if (!exportKey) exportButton.disabled = false;
  exportKey = link[1];
  el('export-access').hidden = true;
  try {
    sessionStorage.setItem('copilot-export-key', exportKey);
  } catch (error) {
    // Keep using the key in memory for this page.
  }
  history.replaceState(history.state, '', location.pathname + location.search);
}
window.addEventListener('hashchange', readExportLink);
readExportLink();
el('export-form').addEventListener('submit', async event => {
  event.preventDefault();
  if (exportButton.disabled) return;
  const script = el('export-script').value;
  exportButton.disabled = true;
  exportStatus.hidden = false;
  exportStatus.classList.remove('error');
  exportStatus.textContent = '正在运行导出脚本…';
  exportOutput.hidden = true;
  exportOutput.textContent = '';
  try {
    const result = await api('/api/export', {script}, {'X-Export-Key': exportKey});
    const {exit_code: code, output, truncated} = result;
    exportStatus.textContent = code === null ? '脚本运行超时。'
      : code === 0 ? '脚本执行完成（退出码 0）。' : `脚本执行失败（退出码 ${code}）。`;
    exportStatus.classList.toggle('error', code !== 0);
    exportOutput.textContent = output + (truncated ? '\n[输出过长，已截断]' : '');
    exportOutput.hidden = !exportOutput.textContent;
    refresh();
  } catch (error) {
    exportStatus.textContent = error.message;
    exportStatus.classList.add('error');
  } finally {
    exportButton.disabled = false;
  }
});
refresh();
