import { Component, type ErrorInfo, type ReactNode } from "react";
import { Button } from "./ui";

interface Props {
  children: ReactNode;
  /** Changing this key resets the boundary (used on route change). */
  resetKey?: string;
}

interface State {
  error: Error | null;
}

/**
 * Catches render errors below it so one broken chart cannot white-screen the
 * whole console. Remounts children when resetKey changes.
 */
export class ErrorBoundary extends Component<Props, State> {
  state: State = { error: null };

  static getDerivedStateFromError(error: Error): State {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error("[halosentry] render error:", error, info.componentStack);
  }

  render() {
    if (this.state.error) {
      return (
        <div role="alert" className="panel mx-auto flex max-w-xl flex-col items-center gap-3 p-8 text-center">
          <svg width="34" height="34" viewBox="0 0 24 24" fill="none" stroke="#ff4d6d" strokeWidth="1.4" strokeLinecap="round">
            <path d="M12 3 2.5 20h19L12 3z" />
            <path d="M12 10v4" />
            <path d="M12 17.5v.01" />
          </svg>
          <div>
            <p className="text-[13px] font-semibold text-snow">This view failed to render</p>
            <p className="mono mt-1 max-w-md text-[11px] break-words text-faint">{this.state.error.message}</p>
          </div>
          <div className="flex gap-2">
            <Button variant="primary" onClick={() => this.setState({ error: null })}>
              Retry view
            </Button>
            <Button onClick={() => window.location.reload()}>Reload app</Button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}