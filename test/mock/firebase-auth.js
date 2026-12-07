// Nachbildung von Firebase Auth für lokale Tests (pro Browser-Tab, sessionStorage). Nur für Tests.
const KEY = 'mock-auth-user';
const subs = new Set();
function mkUser(u) {
  if (!u) return null;
  const user = { uid: u.uid, email: u.email || null, emailVerified: !!u.verified, displayName: u.name || null, isAnonymous: !!u.anon,
    async getIdToken() { const r = await fetch(`/mock/token?uid=${encodeURIComponent(u.uid)}&anon=${u.anon ? 1 : 0}`); return r.text(); },
    async reload() { const d = await (await fetch('/mock/userinfo?uid=' + encodeURIComponent(u.uid))).json(); u.verified = !!d.verified; user.emailVerified = u.verified; sessionStorage.setItem(KEY, JSON.stringify(u)); } };
  return user;
}
export const __auth = { currentUser: mkUser(JSON.parse(sessionStorage.getItem(KEY) || 'null')) };
function setze(u) { sessionStorage.setItem(KEY, JSON.stringify(u)); __auth.currentUser = mkUser(u); subs.forEach(cb => cb(__auth.currentUser)); }
export const getAuth = () => __auth;
export function onAuthStateChanged(auth, cb) { subs.add(cb); setTimeout(() => cb(__auth.currentUser), 50); return () => subs.delete(cb); }
export async function signInAnonymously() {
  await new Promise(r => setTimeout(r, 100));
  setze({ uid: 'anon_' + Math.random().toString(36).slice(2, 10), anon: true });
  return { user: __auth.currentUser };
}
async function konto(pfad, email, pw) {
  const r = await fetch(pfad, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email, pw }) });
  const d = await r.json();
  if (!r.ok) { const e = new Error('auth'); e.code = d.code || 'auth/invalid-credential'; throw e; }
  setze(d); return { user: __auth.currentUser };
}
export const signInWithEmailAndPassword = (auth, email, pw) => konto('/mock/login', email, pw);
export const createUserWithEmailAndPassword = (auth, email, pw) => konto('/mock/register', email, pw);
export async function sendEmailVerification(user) { console.info('Test: Bestätigungslink ' + location.origin + '/mock/verify?email=' + encodeURIComponent(user.email)); }
export async function updateProfile(user, p) { if (p && p.displayName) user.displayName = p.displayName; }
export async function signOut() { setze(null); }
export async function sendPasswordResetEmail() {}
