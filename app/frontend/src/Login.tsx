import { useState } from "react";
import { login } from "./api";
import Logo from "./Logo";

export default function Login({ onSuccess }: { onSuccess: () => void }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");

  const submit = async () => {
    try {
      setError("");
      await login(username, password);
      onSuccess();
    } catch (e) {
      setError((e as Error).message);
    }
  };

  return (
    <main className="login">
      <div className="card">
        <Logo size={84} />
        <h1>CyberSOC <span>AI</span></h1>
        <p className="muted">Assistant d'investigation pour analystes SOC</p>
        <form onSubmit={e => { e.preventDefault(); submit(); }}>
          <label>
            Utilisateur
            <input autoComplete="username" value={username} onChange={e => setUsername(e.target.value)} />
          </label>
          <label>
            Mot de passe
            <input type="password" autoComplete="current-password" value={password}
                   onChange={e => setPassword(e.target.value)} />
          </label>
          {error && <p className="note red" role="alert">{error}</p>}
          <button type="submit" className="btn-primary">Se connecter</button>
        </form>
      </div>
    </main>
  );
}
