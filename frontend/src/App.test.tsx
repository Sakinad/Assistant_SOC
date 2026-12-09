import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import App from "./App";

const INCIDENTS = [
  { alert_id: "A1", timestamp: "2026-11-11T20:48:33.136+0000", severity: 10, rule_id: "5760", rule_desc: "sshd: authentication failed.", hostname: "victime-ubuntu", src_ip: "192.168.56.20", dst_ip: "192.168.56.11", user: "root", mitre_technique: "T1110.001" },
  { alert_id: "A2", timestamp: "2026-11-11T20:49:00.000+0000", severity: 3, rule_id: "5501", rule_desc: "PAM: Login session opened.", hostname: "victime-ubuntu", src_ip: null, dst_ip: null, user: null, mitre_technique: "T1078" },
];

function json(body: unknown, status = 200) {
  return Promise.resolve({ ok: status < 400, status, json: () => Promise.resolve(body) });
}

function mockApi({ loginStatus = 200, incidentsStatus = 200 } = {}) {
  const calls: { url: string; options: RequestInit }[] = [];
  vi.stubGlobal("fetch", vi.fn((url: string, options: RequestInit = {}) => {
    calls.push({ url, options });
    if (url === "/api/login") return loginStatus === 200 ? json({ access_token: "tok", token_type: "bearer" }) : json({}, loginStatus);
    if (url.startsWith("/api/incidents?")) return incidentsStatus === 200 ? json(INCIDENTS) : json({}, incidentsStatus);
    if (url === "/api/incidents/A1/investigate") return json({ alert: INCIDENTS[0], related_events: [{ alert_id: "A2", timestamp: INCIDENTS[1].timestamp, rule_desc: INCIDENTS[1].rule_desc, severity: 3 }] });
    if (url === "/api/incidents/A2/investigate") return json({ alert: INCIDENTS[1], related_events: [] });
    return json({}, 404);
  }));
  return calls;
}

async function signIn(user: ReturnType<typeof userEvent.setup>) {
  await user.type(screen.getByLabelText("Mot de passe"), "secret");
  await user.click(screen.getByRole("button", { name: "Se connecter" }));
}

beforeEach(() => { sessionStorage.clear(); });
afterEach(() => { vi.unstubAllGlobals(); });

test("connexion, liste, filtre, détail et navigation vers un événement lié", async () => {
  const user = userEvent.setup();
  const calls = mockApi();
  render(<App />);
  await signIn(user);

  expect(await screen.findByText("sshd: authentication failed.")).toBeInTheDocument();
  expect(screen.getByText("PAM: Login session opened.")).toBeInTheDocument();
  const incidentCall = calls.find((c) => c.url.startsWith("/api/incidents?"));
  expect((incidentCall?.options.headers as Record<string, string>).Authorization).toBe("Bearer tok");
  expect(screen.getByText("2 incident(s) affiché(s) sur 2")).toBeInTheDocument();

  await user.selectOptions(screen.getByLabelText("Gravité"), "high");
  expect(screen.getByText("1 incident(s) affiché(s) sur 2")).toBeInTheDocument();
  await user.selectOptions(screen.getByLabelText("Gravité"), "");

  await user.click(screen.getByText("sshd: authentication failed."));
  const detail = await screen.findByLabelText("Détail de l'incident");
  expect(await within(detail).findByText("Événements liés (1)")).toBeInTheDocument();
  expect(within(detail).getByText("192.168.56.20 → 192.168.56.11")).toBeInTheDocument();

  await user.click(within(detail).getByRole("button", { name: /PAM: Login session opened/ }));
  expect(await within(detail).findByText("Aucun événement lié.")).toBeInTheDocument();
  expect(within(detail).getAllByText("—").length).toBeGreaterThan(0); // valeurs nulles affichées proprement

  await user.click(within(detail).getByRole("button", { name: "Fermer le détail" }));
  expect(screen.queryByLabelText("Détail de l'incident")).not.toBeInTheDocument();
});

test("mauvais identifiants : message d'erreur et pas d'accès", async () => {
  const user = userEvent.setup();
  mockApi({ loginStatus: 401 });
  render(<App />);
  await signIn(user);
  expect(await screen.findByRole("alert")).toHaveTextContent("Identifiants incorrects.");
  expect(screen.queryByText("Incidents")).not.toBeInTheDocument();
});

test("jeton expiré (401) : retour à la connexion avec un message", async () => {
  const user = userEvent.setup();
  mockApi({ incidentsStatus: 401 });
  render(<App />);
  await signIn(user);
  await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent("Session expirée"));
  expect(screen.getByRole("button", { name: "Se connecter" })).toBeInTheDocument();
  expect(sessionStorage.getItem("token")).toBeNull();
});

test("API injoignable : message clair", async () => {
  const user = userEvent.setup();
  vi.stubGlobal("fetch", vi.fn(() => Promise.reject(new TypeError("Failed to fetch"))));
  render(<App />);
  await signIn(user);
  expect(await screen.findByRole("alert")).toHaveTextContent("API injoignable");
});

test("Échap ferme la fenêtre de détail et rend le focus à la ligne", async () => {
  const user = userEvent.setup();
  mockApi();
  render(<App />);
  await signIn(user);
  const row = (await screen.findByText("sshd: authentication failed.")).closest("tr") as HTMLElement;
  await user.click(row);
  expect(await screen.findByLabelText("Détail de l'incident")).toBeInTheDocument();
  await user.keyboard("{Escape}");
  expect(screen.queryByLabelText("Détail de l'incident")).not.toBeInTheDocument();
  expect(row).toHaveFocus();
});
