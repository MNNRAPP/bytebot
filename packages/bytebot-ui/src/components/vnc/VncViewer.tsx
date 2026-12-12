"use client";

import React, { useRef, useEffect, useState } from "react";

interface VncViewerProps {
  viewOnly?: boolean;
}

const PASSWORD_KEY = "bytebotDesktopPassword";

export function VncViewer({ viewOnly = true }: VncViewerProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const [VncComponent, setVncComponent] = useState<any>(null);
  const [wsUrl, setWsUrl] = useState<string | null>(null);
  const [password, setPassword] = useState<string | null>(null);
  const [input, setInput] = useState("");
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    // Dynamically import the VncScreen component only on the client side
    import("react-vnc").then(({ VncScreen }) => {
      setVncComponent(() => VncScreen);
    });
  }, []);

  useEffect(() => {
    if (typeof window === "undefined") return; // SSR safety‑net
    const proto = window.location.protocol === "https:" ? "wss" : "ws";
    setWsUrl(`${proto}://${window.location.host}/api/proxy/websockify`);
    const stored = window.sessionStorage.getItem(PASSWORD_KEY);
    if (stored) void authenticate(stored);
  }, []);

  async function authenticate(candidate: string) {
    const res = await fetch("/api/desktop-auth", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      credentials: "same-origin",
      body: JSON.stringify({ password: candidate }),
    });
    if (res.ok) {
      window.sessionStorage.setItem(PASSWORD_KEY, candidate);
      setError(null);
      setPassword(candidate);
    } else {
      window.sessionStorage.removeItem(PASSWORD_KEY);
      setPassword(null);
      setError("Incorrect desktop password");
    }
  }

  function resetCredentials() {
    window.sessionStorage.removeItem(PASSWORD_KEY);
    setPassword(null);
    setError("Desktop authentication failed");
  }

  if (!password) {
    return (
      <div className="flex h-full w-full items-center justify-center">
        <form
          className="flex flex-col gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            void authenticate(input);
          }}
        >
          <label htmlFor="desktop-password" className="text-sm">
            Desktop password
          </label>
          <input
            id="desktop-password"
            type="password"
            autoComplete="current-password"
            className="rounded border px-2 py-1"
            value={input}
            onChange={(e) => setInput(e.target.value)}
          />
          {error && <p className="text-sm text-red-600">{error}</p>}
          <button type="submit" className="rounded border px-2 py-1">
            Connect
          </button>
        </form>
      </div>
    );
  }

  return (
    <div ref={containerRef} className="h-full w-full">
      {VncComponent && wsUrl && (
        <VncComponent
          rfbOptions={{
            secure: false,
            shared: true,
            wsProtocols: ["binary"],
            credentials: { password },
          }}
          // autoConnect={true}
          key={viewOnly ? "view-only" : "interactive"}
          url={wsUrl}
          scaleViewport
          viewOnly={viewOnly}
          onSecurityFailure={resetCredentials}
          style={{ width: "100%", height: "100%" }}
        />
      )}
    </div>
  );
}
