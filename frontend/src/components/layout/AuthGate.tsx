import { Activity } from 'lucide-react'
import {
  createContext, useCallback, useContext, useEffect, useMemo, useState, type FormEvent, type ReactNode,
} from 'react'
import { api, SIGNED_OUT } from '../../services/api'
import { ErrorNote } from '../common/ui'

interface AuthState {
  required: boolean
  logout: () => Promise<void>
}

const AuthContext = createContext<AuthState>({ required: false, logout: async () => undefined })
export const useAuth = () => useContext(AuthContext)

function LoginPage({ onDone }: { onDone: () => void }) {
  const [password, setPassword] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      await api.login(password)
      onDone()
    } catch (err) {
      setError((err as Error).message)
      setPassword('')
    } finally {
      setBusy(false)
    }
  }

  return (
    <main className="flex min-h-screen items-center justify-center p-4">
      <form onSubmit={submit} className="w-full max-w-sm space-y-4 rounded-lg border border-line bg-surface p-6">
        <div className="flex items-center gap-2.5">
          <span className="flex h-8 w-8 items-center justify-center rounded-md bg-accent text-white"><Activity className="h-5 w-5" aria-hidden /></span>
          <h1 className="text-lg font-semibold">Sign in to NetPulse</h1>
        </div>
        <label className="block text-sm font-medium">
          Password
          <input type="password" autoComplete="current-password" autoFocus required value={password}
            onChange={(e) => setPassword(e.target.value)} className="field mt-2 block w-full font-normal" />
        </label>
        {error && <ErrorNote>{error}</ErrorNote>}
        <button className="btn btn-primary w-full" disabled={busy}>{busy ? 'Signing in…' : 'Sign in'}</button>
      </form>
    </main>
  )
}

/** Shows the login page when the backend asks for a password. Without one, the dashboard opens directly. */
export function AuthGate({ children }: { children: ReactNode }) {
  const [state, setState] = useState<{ required: boolean; signedIn: boolean } | null>(null)

  const check = useCallback(async () => {
    try {
      const status = await api.authStatus()
      setState({ required: status.required, signedIn: status.signed_in })
    } catch {
      // Backend not running yet: the dashboard itself explains that and keeps retrying
      setState((old) => old ?? { required: false, signedIn: true })
    }
  }, [])

  useEffect(() => {
    void check()
    const signedOut = () => setState({ required: true, signedIn: false })
    window.addEventListener(SIGNED_OUT, signedOut)
    return () => window.removeEventListener(SIGNED_OUT, signedOut)
  }, [check])

  const required = state?.required ?? false
  const value = useMemo(
    () => ({
      required,
      logout: async () => {
        await api.logout()
        setState({ required: true, signedIn: false })
      },
    }),
    [required],
  )
  if (!state) return null
  if (!state.signedIn) return <LoginPage onDone={() => setState({ required: true, signedIn: true })} />
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}
