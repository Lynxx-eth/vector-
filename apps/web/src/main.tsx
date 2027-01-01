import React, { Component, type ErrorInfo, type ReactNode } from 'react';
import ReactDOM from 'react-dom/client';
import { MotionConfig } from 'motion/react';
import App from './App';
import './styles.css';

class ApplicationErrorBoundary extends Component<{ children: ReactNode }, { hasError: boolean }> {
  state = { hasError: false };

  static getDerivedStateFromError() {
    return { hasError: true };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    // Intentionally avoid logging application data or user input to the console.
    console.error('Exposure Intelligence UI failure:', error.name, info.componentStack);
  }

  render() {
    if (this.state.hasError) {
      return (
        <main className="fatal-error" role="alert">
          <div className="fatal-error-card">
            <h1>Unable to render this workspace</h1>
            <p>The interface encountered an unexpected error. Refresh the page to restart the local preview.</p>
            <button onClick={() => window.location.reload()}>Reload workspace</button>
          </div>
        </main>
      );
    }
    return this.props.children;
  }
}

const rootElement = document.getElementById('root');
if (!rootElement) throw new Error('Application root element was not found.');

ReactDOM.createRoot(rootElement).render(
  <React.StrictMode>
    <ApplicationErrorBoundary>
      <MotionConfig reducedMotion="user">
        <App />
      </MotionConfig>
    </ApplicationErrorBoundary>
  </React.StrictMode>,
);
