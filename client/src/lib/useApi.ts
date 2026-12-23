import { useEffect, useRef, useState } from "react";
import { api } from "../api";

interface ResourceState<T> {
  data: T | null;
  loading: boolean;
  error: string | null;
}

/** Fetch a GET resource with abort, loading and error state. */
export function useApi<T>(path: string | null): ResourceState<T> & { reload: () => void } {
  const [state, setState] = useState<ResourceState<T>>({ data: null, loading: Boolean(path), error: null });
  const [tick, setTick] = useState(0);
  const latest = useRef(0);

  useEffect(() => {
    if (!path) {
      setState({ data: null, loading: false, error: null });
      return;
    }
    const id = ++latest.current;
    const ac = new AbortController();
    setState((s) => ({ ...s, loading: true, error: null }));
    api
      .get<T>(path, ac.signal)
      .then((data) => {
        if (latest.current === id) setState({ data, loading: false, error: null });
      })
      .catch((err: unknown) => {
        if ((err as Error)?.name === "AbortError") return;
        if (latest.current === id) {
          setState({ data: null, loading: false, error: err instanceof Error ? err.message : "Request failed" });
        }
      });
    return () => ac.abort();
  }, [path, tick]);

  return { ...state, reload: () => setTick((t) => t + 1) };
}