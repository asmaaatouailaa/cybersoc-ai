import { useState } from "react";
import { login } from "./api";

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
    <div style={{ padding: 24, maxWidth: 320, textAlign: "left" }}>
      <h1>CyberSOC AI</h1>
      <h2>Connexion</h2>
      <form onSubmit={e => { e.preventDefault(); submit(); }}>
        <p><input placeholder="Utilisateur" value={username}
                  onChange={e => setUsername(e.target.value)} style={{ width: "100%" }} /></p>
        <p><input type="password" placeholder="Mot de passe" value={password}
                  onChange={e => setPassword(e.target.value)} style={{ width: "100%" }} /></p>
        <button type="submit">Se connecter</button>
      </form>
      {error && <p style={{ color: "crimson" }}>{error}</p>}
    </div>
  );
}