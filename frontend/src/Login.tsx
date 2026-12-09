import { type FormEvent, useState } from "react";

interface LoginProps {
  onSubmit: (username: string, password: string) => Promise<void>;
  message: string;
}

export default function Login({ onSubmit, message }: LoginProps) {
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    await onSubmit(username, password);
    setBusy(false);
  }

  return (
    <main className="login">
      <form className="card login-card" onSubmit={handleSubmit}>
        <h1><span className="logo" aria-hidden="true" />CyberSOC AI</h1>
        <p className="muted">Connecte-toi pour consulter les incidents.</p>
        <label>
          Identifiant
          <input value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" required />
        </label>
        <label>
          Mot de passe
          <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required />
        </label>
        {message && <p role="alert" className="error">{message}</p>}
        <button type="submit" disabled={busy}>{busy ? "Connexion…" : "Se connecter"}</button>
      </form>
    </main>
  );
}
