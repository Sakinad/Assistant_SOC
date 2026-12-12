import { useState } from "react";
import { searchKnowledge } from "../api";
import type { KnowledgeItem } from "../types";

const EXAMPLES = [
  "brute force T1110",
  "encoded powershell",
  "SQL injection CWE-89",
  "lateral movement RDP",
];

export default function Knowledge() {
  const [query, setQuery] = useState("brute force T1110");
  const [items, setItems] = useState<KnowledgeItem[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const run = async (value: string) => {
    setBusy(true);
    try {
      setItems(await searchKnowledge(value, 5));
      setError(null);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "recherche impossible");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="knowledge">
      <form
        className="row"
        onSubmit={(event) => {
          event.preventDefault();
          run(query);
        }}
      >
        <input
          className="grow"
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          placeholder="question ou identifiant (T1110, CVE-…, CWE-…)"
        />
        <button disabled={busy}>{busy ? "recherche…" : "Rechercher"}</button>
      </form>

      <div className="row examples">
        {EXAMPLES.map((example) => (
          <button
            key={example}
            className="ghost"
            onClick={() => {
              setQuery(example);
              run(example);
            }}
          >
            {example}
          </button>
        ))}
      </div>

      {error && <p className="error">{error}</p>}

      {items && (
        <ol className="sources">
          {items.map((item) => (
            <li key={item.chunk_id}>
              <div className="source-head">
                <span className="mono ref">{item.ref}</span>
                <span className="muted">{item.title}</span>
                <span className={`pill ${item.source_type}`}>{item.source_type}</span>
                <span className="score">{item.score}</span>
              </div>
              <p>{item.snippet}</p>
            </li>
          ))}
        </ol>
      )}
    </div>
  );
}
