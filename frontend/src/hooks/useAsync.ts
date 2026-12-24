import { useCallback, useEffect, useRef, useState } from 'react'

/** Load data on mount and whenever `load` changes; keeps old data visible while reloading. */
export function useAsync<T>(load: () => Promise<T>) {
  const [data, setData] = useState<T | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)
  const latest = useRef(0)

  const reload = useCallback(async () => {
    const id = ++latest.current
    setLoading(true)
    try {
      const result = await load()
      if (id === latest.current) {
        setData(result)
        setError(null)
      }
    } catch (e) {
      if (id === latest.current) setError(e instanceof Error ? e.message : 'Something went wrong')
    } finally {
      if (id === latest.current) setLoading(false)
    }
  }, [load])

  useEffect(() => {
    void reload()
  }, [reload])

  return { data, error, loading, reload, setData }
}
