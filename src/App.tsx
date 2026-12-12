import { useEffect, useState } from 'react'
import { analyze, type Result } from './scanner'
import { backend } from './backend'

const COLORS = { Safe: 'bg-green-600', Suspicious: 'bg-amber-500', Dangerous: 'bg-red-600' }
type Row = { id: string; excerpt: string; score: number; label: Result['label']; created_at: string }

export default function App() {
  const [signedIn, setSignedIn] = useState(false)
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [msg, setMsg] = useState('')
  const [text, setText] = useState('')
  const [result, setResult] = useState<Result | null>(null)
  const [history, setHistory] = useState<Row[]>([])

  async function loadHistory() {
    const { data, error } = await backend()
      .from('scans').select('id, excerpt, score, label, created_at')
      .order('created_at', { ascending: false }).limit(20)
    if (error) { setMsg('Could not load history'); return }
    setHistory((data ?? []) as Row[])
  }

  useEffect(() => { if (signedIn) loadHistory() }, [signedIn])

  async function signUp() {
    setMsg('')
    const { error } = await backend().auth.signUp.email({ email, password, name: email.split('@')[0] })
    if (error) setMsg(error.message ?? 'Sign-up failed')
    else setMsg('Account created. If asked, verify your email, then sign in.')
  }

  async function signIn() {
    setMsg('')
    const { error } = await backend().auth.signIn.email({ email, password })
    if (error) setMsg(error.message ?? 'Sign-in failed')
    else { setMsg(''); setSignedIn(true) }
  }

  async function signOut() {
    await backend().auth.signOut()
    setSignedIn(false); setHistory([]); setResult(null)
  }

  async function scan() {
    if (!text.trim()) return
    const r = analyze(text)
    setResult(r)
    const { error } = await backend().from('scans').insert({
      excerpt: text.trim().slice(0, 80), score: r.score, label: r.label, reasons: r.reasons,
    })
    if (error) setMsg('Scan done, but it could not be saved')
    else loadHistory()
  }

  return (
    <main className="min-h-screen bg-slate-900 text-slate-100 p-4">
      <div className="mx-auto max-w-2xl space-y-6">
        <header className="flex items-start justify-between">
          <div>
            <h1 className="text-3xl font-bold">ScamSentry AI</h1>
            <p className="text-slate-400">Paste a link or message to check if it looks like a scam.</p>
          </div>
          {signedIn && <button onClick={signOut} className="text-sm underline">Sign out</button>}
        </header>

        {!signedIn ? (
          <section className="space-y-3 rounded-lg bg-slate-800 p-4">
            <h2 className="text-xl font-semibold">Sign in to scan and save history</h2>
            <input aria-label="Email" type="email" className="w-full rounded bg-slate-700 p-2"
              placeholder="Email" value={email} onChange={e => setEmail(e.target.value)} />
            <input aria-label="Password" type="password" className="w-full rounded bg-slate-700 p-2"
              placeholder="Password (8+ characters)" value={password} onChange={e => setPassword(e.target.value)} />
            <div className="flex gap-3">
              <button onClick={signIn} className="rounded bg-sky-600 px-4 py-2 font-semibold">Sign in</button>
              <button onClick={signUp} className="rounded border border-slate-500 px-4 py-2">Create account</button>
            </div>
            {msg && <p role="status" className="text-amber-300">{msg}</p>}
          </section>
        ) : (
          <>
            <textarea aria-label="Link or message to scan"
              className="w-full rounded-lg bg-slate-800 p-3 min-h-32 outline-none focus:ring-2 ring-sky-500"
              placeholder="Paste a URL, SMS or email text..." value={text} onChange={e => setText(e.target.value)} />
            <button onClick={scan} className="rounded-lg bg-sky-600 px-5 py-2 font-semibold hover:bg-sky-500">Scan</button>
            {msg && <p role="status" className="text-amber-300">{msg}</p>}

            {result && (
              <section className="space-y-3 rounded-lg bg-slate-800 p-4" aria-live="polite">
                <div className="flex items-center gap-3">
                  <span className={`rounded px-3 py-1 font-bold ${COLORS[result.label]}`}>{result.label}</span>
                  <span className="text-2xl font-bold">{result.score}/100</span>
                </div>
                <ul className="list-disc space-y-1 pl-5">{result.reasons.map(r => <li key={r}>{r}</li>)}</ul>
              </section>
            )}

            {history.length > 0 && (
              <section>
                <h2 className="mb-2 text-xl font-semibold">Your recent scans</h2>
                <ul className="space-y-2">
                  {history.map(h => (
                    <li key={h.id} className="flex justify-between rounded bg-slate-800 p-2 text-sm">
                      <span className="truncate pr-2">{h.excerpt}</span>
                      <span className="shrink-0">{h.label} ({h.score})</span>
                    </li>
                  ))}
                </ul>
              </section>
            )}
          </>
        )}
      </div>
    </main>
  )
}

