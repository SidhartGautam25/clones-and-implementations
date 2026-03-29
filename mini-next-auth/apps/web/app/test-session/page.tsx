"use client";

import { useSession } from "mini-auth";

export default function TestSessionPage() {
  const { data, status } = useSession();

  if (status === "loading") return <div>Loading...</div>;

  return (
    <div style={{ padding: "20px" }}>
      <h1>Session Test</h1>

      {data ? (
        <>
          <p>✅ Logged in</p>
          <pre>{JSON.stringify(data, null, 2)}</pre>
        </>
      ) : (
        <p>❌ Not logged in</p>
      )}
    </div>
  );
}
