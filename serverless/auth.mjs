import { adminRedirect, adminUI, readForm } from '../dist/server/cms-http.js';
import { esc } from '../dist/server/layout.js';
import css from '../dist/server/account-css.js';
import { allow, find, grant, session } from './store.mjs';
import { challenges } from './challenges.mjs';
import { browserToken, checkPassword, cookie, cookies, emailOf, encodePassword, identityOf, nextId, sha, token } from '../auth/secrets.mjs';
import { passwordInput, sessionLife, setCookie } from '../auth/sessions.mjs';
import { back, current, decorate, emailInput, forgotAccountView, forgotPasswordView, form, hidden, loginView, newPassword, passwords, path, signout, view } from '../auth/pages.mjs';

const retired = new Set(['/admin/reset-password/', '/admin/recovery-images/', '/admin/image-verification/']);
const recoveryRoutes = new Set([path.forgot, path.lost]);
const accountRoutes = new Set([path.login, path.exit, path.account, path.first, path.editor]);
const closed = (status, error) => Response.json({ error }, { status, headers: { 'Cache-Control': 'no-store' } });
const screen = account => account.temporary_password ? path.first : '/admin/';

export function createAdminHandler({ worker, turso, bucket }) {
  const db = turso?.DB ?? null;
  const site = { DB: db, BUCKET: bucket ?? null };
  const secure = true;
  const visual = turso ? challenges(turso, secure) : null;

  async function signInPage(req, peer, { message, status, refresh = false } = {}) {
    const issued = await visual.issue(req, peer, refresh);
    if (!issued) return loginView(req, { message: 'limited', status: 429 });
    const response = loginView(req, { message, status, challenge: issued.challenge });
    return issued.cookie ? setCookie(response, issued.cookie) : response;
  }

  async function recoveryPage(req, peer, kind, { message, status, refresh = false } = {}) {
    const issued = await visual.issue(req, peer, refresh);
    if (!issued) return (kind === 'password' ? forgotPasswordView : forgotAccountView)(req, { message: 'limited', status: 429 });
    const response = (kind === 'password' ? forgotPasswordView : forgotAccountView)(req, { message, status, challenge: issued.challenge });
    return issued.cookie ? setCookie(response, issued.cookie) : response;
  }

  async function accountRoute(req, url, user, loginKey, peer) {
    const target = url.pathname, get = req.method === 'GET', { t } = adminUI(req);
    if (target === path.exit) {
      if (get) return adminRedirect(path.login);
      if (loginKey) await db.prepare('DELETE FROM sessions WHERE token_hash=?').bind(loginKey).run();
      return setCookie(adminRedirect(path.login), cookie(cookies.login, '', 0, secure));
    }
    if (target === path.login) {
      if (get) {
        if (user) return adminRedirect(screen(user));
        return signInPage(req, peer, { refresh: url.searchParams.get('refresh') === '1' });
      }
      if (!await allow(turso, 'challenge:submit:' + peer, 30, 300_000)) return loginView(req, { status: 429, message: 'limited' });
      const fields = await readForm(req), result = await visual.check(req, fields);
      if (result !== 'passed') return signInPage(req, peer, { status: 422, message: result });
      const name = identityOf(fields.get('identity')), account = await find(db, name);
      if (!await allow(turso, 'login-global', 40, 15 * 60_000) ||
          !await allow(turso, 'login:' + sha(account?.id || name || ''), 9, 15 * 60_000)) {
        return signInPage(req, peer, { status: 429, message: 'limited', refresh: true });
      }
      if (!await checkPassword(fields.get('password'), account?.password_hash)) {
        return signInPage(req, peer, { status: 401, message: 'login', refresh: true });
      }
      const response = await turso.transaction(async tx => {
        const latest = await find(tx, name);
        if (!latest || latest.id !== account.id || latest.password_hash !== account.password_hash) return null;
        if (loginKey) await tx.prepare('DELETE FROM sessions WHERE token_hash=?').bind(loginKey).run();
        const raw = await grant(tx, latest.id);
        return setCookie(adminRedirect(screen(latest)), cookie(cookies.login, raw, sessionLife / 1000, secure));
      });
      return response ?? signInPage(req, peer, { status: 401, message: 'login', refresh: true });
    }
    if (!user) return get ? adminRedirect(path.login) : closed(401, 'sign_in_required');
    const expected = screen(user), first = target === path.first;
    if (expected !== '/admin/' && target !== expected) return adminRedirect(expected);
    if (first && !user.temporary_password) return adminRedirect(path.account);
    if (target === path.editor && user.role !== 'admin') return closed(403, 'administrator_required');
    const person = target === path.editor;
    function template(options = {}) {
      if (first) return view(req, t('Change your initial password', '更改初始密码'),
        form(target, newPassword(t), t('Continue', '继续')) + signout(t), { description: passwords(t), ...options });
      if (person) return view(req, t('Create an Editor', '创建编辑账号'),
        form(target, emailInput(t) + newPassword(t) + current(t), t('Create Editor', '创建编辑')) +
        `<p><a href="${path.account}">${t('Account settings', '账号设置')}</a></p>`, { description: passwords(t), ...options });
      return view(req, t('Account settings', '账号设置'),
        `<dl><dt>${t('Email', '电子邮箱')}</dt><dd>${esc(user.email)}</dd>
        <dt>${t('User ID', '用户 ID')}</dt><dd><code id="user-id">${esc(user.id)}</code></dd>
        <dt>${t('Role', '角色')}</dt><dd>${user.role === 'admin' ? t('Administrator', '管理员') : t('Editor', '编辑')}</dd></dl>` +
        (user.role === 'admin' ? `<p><a href="${path.editor}">${t('Create an Editor', '创建编辑账号')}</a></p>` : '') +
        `<h2>${t('Update email', '更新电子邮箱')}</h2>` +
        form(target, hidden('action', 'email') + emailInput(t, user.email) + current(t), t('Save email', '保存电子邮箱')) +
        `<h2>${t('Update password', '更新密码')}</h2><p>${passwords(t)}</p>` +
        form(target, hidden('action', 'password') + current(t) + newPassword(t), t('Save password', '保存密码')) + signout(t), options);
    }
    if (get) return template({ message: url.searchParams.has('saved') ? 'saved' : undefined });
    if (!await allow(turso, 'manage:' + user.id, 15, 900_000)) return template({ status: 429, message: 'limited' });
    const fields = await readForm(req);
    if (!first && !await checkPassword(fields?.get('current'), user.password_hash)) return template({ status: 403, message: 'current' });
    const latest = () => session(db, loginKey);
    const email = first ? null : emailOf(fields?.get('email'));
    const available = () => email && db.prepare('SELECT 1 FROM accounts WHERE email=? AND id<>?').bind(email, person ? '' : user.id).first();
    if (!first && !person && fields?.get('action') === 'email') {
      return turso.transaction(async tx => {
        if (!await session(tx, loginKey)) return closed(401, 'sign_in_required');
        if (!await available()) return template({ status: 422, message: 'email' });
        await tx.prepare('UPDATE accounts SET email=? WHERE id=?').bind(email, user.id).run();
        const raw = await grant(tx, user.id);
        return setCookie(adminRedirect(path.account + '?saved=1'), cookie(cookies.login, raw, sessionLife / 1000, secure));
      });
    }
    const password = passwordInput(fields);
    if (!password || (!first && !person && fields.get('action') !== 'password') ||
        (!person && await checkPassword(password, user.password_hash))) return template({ status: 422, message: 'password' });
    const value = await encodePassword(password);
    return turso.transaction(async tx => {
      const account = await session(tx, loginKey);
      if (!account) return closed(401, 'sign_in_required');
      if (person) {
        if (account.role !== 'admin') return closed(403, 'administrator_required');
        if (!await available()) return template({ status: 422, message: 'email' });
        const id = nextId();
        await tx.prepare('INSERT INTO accounts (id,email,password_hash) VALUES (?,?,?)').bind(id, email, value).run();
        await tx.prepare("INSERT INTO memberships(user_id,role) VALUES (?,'editor')").bind(id).run();
        return view(req, t('Editor created', '编辑账号已创建'),
          `<p>${esc(email)}</p><p><code>${esc(id)}</code></p><p><a href="${path.account}">${t('Account settings', '账号设置')}</a></p>`);
      }
      await tx.prepare('UPDATE accounts SET password_hash=?,temporary_password=0 WHERE id=?').bind(value, user.id).run();
      const raw = await grant(tx, user.id);
      return setCookie(adminRedirect(first ? '/admin/' : path.account + '?saved=1'), cookie(cookies.login, raw, sessionLife / 1000, secure));
    });
  }

  async function recovery(req, url, peer, kind) {
    const get = req.method === 'GET', { t } = adminUI(req);
    if (get) return decorate(await recoveryPage(req, peer, kind, { refresh: url.searchParams.get('refresh') === '1' }), false, secure);
    if (!await allow(turso, 'challenge:submit:' + peer, 30, 300_000)) return decorate(await recoveryPage(req, peer, kind, { status: 429, message: 'limited' }), false, secure);
    const fields = await readForm(req), result = await visual.check(req, fields);
    if (result !== 'passed') return decorate(await recoveryPage(req, peer, kind, { status: 422, message: result, refresh: true }), false, secure);

    if (kind === 'password') {
      const name = identityOf(fields.get('identity')), account = await find(db, name);
      if (!await allow(turso, 'recovery:' + sha(account?.id || name || ''), 3, 3600_000)) {
        return decorate(await recoveryPage(req, peer, kind, { status: 429, message: 'limited', refresh: true }), false, secure);
      }
      if (!account) {
        return decorate(await recoveryPage(req, peer, kind, { status: 401, message: 'login', refresh: true }), false, secure);
      }
      const newPass = token().slice(0, 20);
      const hash = await encodePassword(newPass);
      await turso.transaction(async tx => {
        await tx.prepare('UPDATE accounts SET password_hash=?,temporary_password=1 WHERE id=?').bind(hash, account.id).run();
      });
      return decorate(view(req, t('Password reset', '密码已重置'),
        `<p>${t('Your temporary password:', '你的临时密码：')}</p><p><code style="font-size:1.2em;user-select:all;">${esc(newPass)}</code></p>
        <p>${t('Use this password to sign in. You will be asked to set a new password.', '使用此密码登录。你将被要求设置新密码。')}</p>
        <p><a href="${path.login}">${t('Sign in now', '立即登录')}</a></p>`), false, secure);
    }
    const email = emailOf(fields.get('email'));
    if (!email) {
      return decorate(await recoveryPage(req, peer, kind, { status: 422, message: 'email', refresh: true }), false, secure);
    }
    const existing = await db.prepare('SELECT id FROM accounts WHERE email=?').bind(email).first();
    if (existing) {
      return decorate(await recoveryPage(req, peer, kind, { status: 422, message: 'email', refresh: true }), false, secure);
    }
    const password = passwordInput(fields);
    if (!password) {
      return decorate(await recoveryPage(req, peer, kind, { status: 422, message: 'password', refresh: true }), false, secure);
    }
    const admin = await db.prepare(`SELECT a.id, a.email FROM accounts a
      JOIN memberships m ON m.user_id=a.id WHERE m.role='admin' LIMIT 1`).first();
    if (!admin) {
      return decorate(view(req, t('No administrator found', '未找到管理员账号'),
        `<p>${t('No administrator account exists in the system.', '系统中不存在管理员账号。')}</p>` + back(t), { status: 500 }), false, secure);
    }
    if (!await allow(turso, 'recovery:' + sha(admin.id), 3, 3600_000)) {
      return decorate(await recoveryPage(req, peer, kind, { status: 429, message: 'limited', refresh: true }), false, secure);
    }
    const hash = await encodePassword(password);
    await turso.transaction(async tx => {
      await tx.prepare('UPDATE accounts SET email=?,password_hash=?,temporary_password=0 WHERE id=?')
        .bind(email, hash, admin.id).run();
    });
    return decorate(view(req, t('Account recovered', '账号已恢复'),
      `<p>${t('Your account has been recovered with new credentials:', '你的账号已使用新凭据恢复：')}</p>
      <dl><dt>${t('Email', '电子邮箱')}</dt><dd><strong>${esc(email)}</strong></dd>
      <dt>${t('User ID', '用户 ID')}</dt><dd><code style="user-select:all;">${esc(admin.id)}</code></dd></dl>
      <p>${t('Use your new email and password to sign in.', '使用你的新电子邮箱和密码登录。')}</p>
      <p><a href="${path.login}">${t('Sign in now', '立即登录')}</a></p>`), false, secure);
  }

  async function route(req) {
    const url = new URL(req.url);
    const target = url.pathname, get = req.method === 'GET';
    if (target === '/admin') return adminRedirect('/admin/');
    if (get && target === path.asset + 'account.css') {
      return new Response(css, { headers: { 'Content-Type': 'text/css; charset=utf-8' } });
    }
    if (target.startsWith(path.challengeImages)) {
      const card = /^\/admin\/challenge-images\/([A-Za-z0-9_-]{22})\/([A-Za-z0-9_-]{22})\.png$/.exec(target);
      const bytes = get && card && visual ? await visual.image(req, card[1], card[2]) : null;
      return bytes ? new Response(bytes, { headers: {
        'Content-Type': 'image/png', 'Cache-Control': 'private, no-store',
        'X-Content-Type-Options': 'nosniff', 'Cross-Origin-Resource-Policy': 'same-origin'
      } }) : closed(404, 'missing');
    }
    if (retired.has(target) || retired.has(target + '/')) return closed(403, 'recovery_unavailable');
    if (recoveryRoutes.has(target)) {
      if (req.method === 'HEAD') return closed(405, 'method');
      return recovery(req, url, peerOf(req), target === path.forgot ? 'password' : 'account');
    }
    const loginKey = browserToken(req, cookies.login);
    const user = loginKey && db ? await session(db, loginKey) : null;
    if (accountRoutes.has(target)) {
      if (req.method === 'HEAD') return closed(405, 'method');
      return decorate(await accountRoute(req, url, user, loginKey, peerOf(req)), false, secure);
    }
    if (!user || screen(user) !== '/admin/') {
      return !get || target.startsWith('/admin/api') || target.startsWith('/admin/images/') ?
        closed(user ? 403 : 401, 'sign_in_required') : adminRedirect(user ? screen(user) : path.login);
    }
    const headers = new Headers(req.headers);
    headers.set('oai-authenticated-user-id', user.id);
    const init = { method: req.method, headers };
    if (!get && req.method !== 'HEAD' && req.body) {
      init.body = req.body;
      init.duplex = 'half';
    }
    return decorate(await worker.fetch(new Request(req.url, init), site), true, secure);
  }

  return async function handle(req) {
    if (!db || !turso) {
      const { page, t } = adminUI(req);
      return page(t('<h1>Database binding unavailable</h1>', '<h1>数据库不可用</h1>'), 503);
    }
    if (req.method === 'POST' && req.headers.get('Origin') !== new URL(req.url).origin) {
      return closed(403, 'request_rejected');
    }
    try {
      return await route(req);
    } catch (error) {
      if (error.message === 'PASSWORD_CAPACITY') return closed(429, 'limited');
      console.error('ASL_ADMIN_FAILED');
      const { page, t } = adminUI(req);
      return page(t('<h1>Temporary admin error</h1><p>Try again shortly.</p>', '<h1>管理后台暂时出错</h1><p>请稍后重试。</p>'), 503);
    }
  };
}

function peerOf(req) {
  const trusted = req.headers.get('x-vercel-forwarded-for')?.split(',')[0].trim();
  const forwarded = req.headers.get('x-forwarded-for')?.split(',').pop()?.trim();
  const real = req.headers.get('x-real-ip')?.trim();
  return sha(trusted || real || forwarded || 'unknown');
}
