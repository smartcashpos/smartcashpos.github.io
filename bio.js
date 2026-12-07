/* SmartCash POS - الدخول بالبصمة أو الوجه (WebAuthn)
 * البصمة ما بتطلع من الجوال: المتصفح بيطلب من الجوال يتأكد من صاحبه، وإحنا بنستلم بس "نجح/ما نجح".
 * بعد أول دخول بكلمة السر، كل فتح جديد للصفحة بيطلب البصمة قبل ما تبين البيانات.
 */
(function () {
  const RP = 'SmartCash POS';
  const k = (scope, uid) => `sc_bio_${scope}_${uid}`;
  const kNo = (scope, uid) => `sc_bio_no_${scope}_${uid}`;
  const kOpen = (scope) => `sc_bio_open_${scope}`;
  const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
  const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  const rnd = () => crypto.getRandomValues(new Uint8Array(32));
  const get = (key) => { try { return localStorage.getItem(key); } catch (_) { return null; } };
  const set = (key, v) => { try { v == null ? localStorage.removeItem(key) : localStorage.setItem(key, v); } catch (_) {} };

  const css = `
  .bio-ov{position:fixed;inset:0;z-index:9999;display:flex;align-items:center;justify-content:center;padding:20px;
    background:radial-gradient(circle at 50% 30%,#1e293b,#020617);font-family:inherit;color:#e2e8f0;direction:rtl}
  .bio-box{width:100%;max-width:360px;text-align:center;animation:bioIn .35s ease}
  .bio-ic{width:96px;height:96px;margin:0 auto 18px;border-radius:30px;display:grid;place-items:center;
    background:linear-gradient(140deg,#f97316,#ea580c);box-shadow:0 18px 50px -12px rgba(249,115,22,.6)}
  .bio-ic svg{width:52px;height:52px;stroke:#fff;fill:none;stroke-width:1.6;stroke-linecap:round}
  .bio-box h2{margin:0 0 6px;font-size:21px;color:#fff}.bio-box p{margin:0 0 22px;color:#94a3b8;font-size:14px;line-height:1.7}
  .bio-btn{display:block;width:100%;border:0;border-radius:14px;padding:14px;font:inherit;font-weight:700;font-size:15px;cursor:pointer;margin-top:10px}
  .bio-pri{background:#f97316;color:#fff}.bio-sec{background:transparent;color:#94a3b8;border:1px solid #334155}
  .bio-err{color:#f87171;font-size:13px;min-height:20px;margin-top:10px}
  @keyframes bioIn{from{opacity:0;transform:translateY(12px)}to{opacity:1;transform:none}}`;
  const icon = '<svg viewBox="0 0 24 24"><path d="M12 11v3"/><path d="M8.5 7.5A5 5 0 0 1 17 11v2a12 12 0 0 1-1 4.5"/><path d="M7 11a5 5 0 0 1 .4-2"/><path d="M7 14c0 2 .5 3.5 1.2 5"/><path d="M10 11a2 2 0 0 1 4 0v2c0 2.5-.5 5-1.5 7"/><path d="M5 18c-.6-1.5-1-3.3-1-5v-2a8 8 0 0 1 14.8-4.2"/><path d="M20 11v2c0 1.2-.1 2.3-.3 3.4"/></svg>';

  function overlay(html) {
    if (!document.getElementById('bio-css')) {
      const s = document.createElement('style'); s.id = 'bio-css'; s.textContent = css; document.head.appendChild(s);
    }
    const o = document.createElement('div');
    o.className = 'bio-ov';
    o.innerHTML = `<div class="bio-box"><div class="bio-ic">${icon}</div>${html}<div class="bio-err"></div></div>`;
    document.body.appendChild(o);
    return o;
  }

  async function supported() {
    try {
      return !!(window.PublicKeyCredential && window.isSecureContext &&
        await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable());
    } catch (_) { return false; }
  }

  async function enroll(scope, uid, name) {
    const cred = await navigator.credentials.create({
      publicKey: {
        challenge: rnd(),
        rp: { name: RP },
        user: { id: new TextEncoder().encode(String(uid).slice(0, 64)), name: name || RP, displayName: name || RP },
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
        authenticatorSelection: { authenticatorAttachment: 'platform', userVerification: 'required', residentKey: 'discouraged' },
        timeout: 60000,
        attestation: 'none',
      },
    });
    if (!cred) throw new Error('cancel');
    set(k(scope, uid), b64(cred.rawId));
    set(kNo(scope, uid), null);
    return true;
  }

  async function verify(scope, uid) {
    const id = get(k(scope, uid));
    if (!id) return false;
    const a = await navigator.credentials.get({
      publicKey: { challenge: rnd(), allowCredentials: [{ type: 'public-key', id: unb64(id) }], userVerification: 'required', timeout: 60000 },
    });
    if (!a || b64(a.rawId) !== id) return false;
    const flags = new Uint8Array(a.response.authenticatorData)[32];
    return (flags & 0x04) === 0x04; // الجوال أكّد صاحبه (بصمة/وجه/قفل الشاشة)
  }

  const msg = (e) => (e && e.name === 'NotAllowedError') ? 'انلغت أو انتهى الوقت. جرّب كمان مرة' : 'ما زبطت. جرّب كمان مرة';

  const Bio = {
    supported,
    enabled: (scope, uid) => !!get(k(scope, uid)),
    disable: (scope, uid) => { set(k(scope, uid), null); set(kNo(scope, uid), '1'); },
    /** هالتبويب انفتح بالبصمة أو بكلمة السر؟ */
    isOpen: (scope) => { try { return sessionStorage.getItem(kOpen(scope)) === '1'; } catch (_) { return false; } },
    markOpen: (scope) => { try { sessionStorage.setItem(kOpen(scope), '1'); } catch (_) {} },

    /** شاشة القفل: بترجع true إذا البصمة نجحت، false إذا اختار يدخل بكلمة السر */
    lock(scope, uid, title) {
      return new Promise((resolve) => {
        const o = overlay(`<h2>${title || 'افتح بالبصمة'}</h2><p>استعمل بصمة إصبعك أو وجهك لتكمل</p>
          <button class="bio-btn bio-pri">افتح بالبصمة أو الوجه</button>
          <button class="bio-btn bio-sec">دخول بكلمة السر</button>`);
        const [go, pw] = o.querySelectorAll('button');
        const err = o.querySelector('.bio-err');
        // auto: محاولة تلقائية أول ما تفتح الصفحة (الآيفون أحياناً بيرفضها بدون ضغطة، فما بنعرض خطأ)
        const tryIt = async (auto) => {
          err.textContent = '';
          try {
            if (await verify(scope, uid)) { Bio.markOpen(scope); o.remove(); resolve(true); }
            else if (!auto) err.textContent = 'ما زبطت. جرّب كمان مرة';
          } catch (e) { if (!auto) err.textContent = msg(e); }
        };
        go.onclick = () => tryIt(false);
        pw.onclick = () => { o.remove(); resolve(false); };
        setTimeout(() => tryIt(true), 350);
      });
    },

    /** بعد الدخول بكلمة السر: نعرض تفعيل البصمة مرة وحدة */
    async offer(scope, uid, name) {
      if (Bio.enabled(scope, uid) || get(kNo(scope, uid)) || !(await supported())) return;
      return new Promise((resolve) => {
        const o = overlay(`<h2>الدخول بالبصمة</h2><p>بدل ما تكتب كلمة السر كل مرة، افتح الحساب ببصمة إصبعك أو وجهك.<br>البصمة بتضل على جوالك وما بتنبعث لأي حدا.</p>
          <button class="bio-btn bio-pri">فعّل البصمة</button>
          <button class="bio-btn bio-sec">مش هسا</button>`);
        const [yes, no] = o.querySelectorAll('button');
        const err = o.querySelector('.bio-err');
        yes.onclick = async () => {
          err.textContent = '';
          try { await enroll(scope, uid, name); o.remove(); resolve(true); } catch (e) { err.textContent = msg(e); }
        };
        no.onclick = () => { set(kNo(scope, uid), '1'); o.remove(); resolve(false); };
      });
    },

    /** زر تشغيل/إيقاف من الإعدادات */
    async toggle(scope, uid, name) {
      if (Bio.enabled(scope, uid)) { Bio.disable(scope, uid); return false; }
      if (!(await supported())) throw new Error('جوالك أو متصفحك ما بيدعم البصمة');
      await enroll(scope, uid, name);
      return true;
    },
  };
  window.Bio = Bio;
})();
