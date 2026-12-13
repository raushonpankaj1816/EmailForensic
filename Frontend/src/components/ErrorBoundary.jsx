import { Component } from "react";

// EF-028: minimal error boundary so a runtime render error shows a recoverable
// message instead of blanking the whole application.
export default class ErrorBoundary extends Component {
  constructor(props) {
    super(props);
    this.state = { error: null };
  }

  static getDerivedStateFromError(error) {
    return { error };
  }

  componentDidCatch(error, info) {
    console.error("EmailForensic UI error:", error, info);
  }

  render() {
    if (this.state.error) {
      return (
        <div
          role="alert"
          style={{
            margin: "40px auto",
            maxWidth: "560px",
            padding: "28px",
            border: "1px solid rgba(255, 107, 107, 0.4)",
            borderRadius: "12px",
            background: "rgba(255, 107, 107, 0.06)",
            textAlign: "center",
            color: "#eaf2f7",
          }}
        >
          <h2 style={{ color: "#ff6b6b", marginBottom: "10px" }}>Something went wrong</h2>
          <p style={{ fontSize: "14px", wordBreak: "break-word" }}>
            {String(this.state.error?.message || this.state.error)}
          </p>
          <button
            type="button"
            onClick={() => this.setState({ error: null })}
            style={{
              marginTop: "14px",
              padding: "10px 20px",
              border: "1px solid rgba(120, 190, 255, 0.35)",
              borderRadius: "8px",
              background: "rgba(120, 190, 255, 0.12)",
              color: "#eaf2f7",
              cursor: "pointer",
            }}
          >
            Try again
          </button>
        </div>
      );
    }

    return this.props.children;
  }
}
