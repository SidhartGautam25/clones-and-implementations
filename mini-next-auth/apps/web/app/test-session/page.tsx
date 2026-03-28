"use client";

import { useSession } from "mini-auth";

export default function TestSessionPage() {
  const { session, loading } = useSession();

  if (loading) return <div>Loading...</div>;

  return (
    <div style={{ padding: "20px" }}>
      <h1>Session Test</h1>

      {session ? (
        <>
          <p>✅ Logged in</p>
          <pre>{JSON.stringify(session, null, 2)}</pre>
        </>
      ) : (
        <p>❌ Not logged in</p>
      )}
    </div>
  );
}