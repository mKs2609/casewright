import type {
  Action,
  AuditCheck,
  AuthOptions,
  DemoScenario,
  Feedback,
  FeedbackLabel,
  FeedbackSummary,
  IncidentDetail,
  IncidentSummary,
  RedTeamCard,
  ToReview,
  User,
} from "./types";

/** A refusal from the server, with its own message (which never repeats what was sent). */
export class ApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

/** What to show for a failure: the server's own message, or the page's fallback for anything else. */
export function errorText(failure: unknown, fallback: string): string {
  return failure instanceof Error ? failure.message : fallback;
}

let onSessionLost: () => void = () => {};

const SCENARIO_NAME = /^[a-z_]{1,40}$/;

/** Called when the session has ended and cannot be renewed, so the app can show the login screen. */
export function setSessionLostHandler(handler: () => void): void {
  onSessionLost = handler;
}

let refreshing: Promise<boolean> | null = null;

/**
 * Renews the session, one refresh at a time. A refresh token works once, and the gateway treats a
 * second use as theft and ends the session (ADR-26), so two requests that find the access token
 * expired must share one refresh. Web Locks stretches that across browser tabs.
 */
function refreshOnce(): Promise<boolean> {
  refreshing ??= (async () => {
    const renew = async () => (await fetch("/api/auth/refresh", { method: "POST" })).ok;
    return navigator.locks ? navigator.locks.request("session-refresh", renew) : renew();
  })()
    .catch(() => false)
    .finally(() => {
      refreshing = null;
    });
  return refreshing;
}

type Method = "GET" | "POST";

async function send(method: Method, path: string, body?: unknown, signal?: AbortSignal): Promise<Response> {
  try {
    return await fetch(`/api${path}`, {
      method,
      headers: body === undefined ? undefined : { "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal,
    });
  } catch (failure) {
    if (signal?.aborted) {
      throw failure;
    }
    throw new ApiError(0, "Could not reach the server. Check that the gateway is running, then try again.");
  }
}

/** Sends a request, renewing the session once if it has expired. Any refusal becomes an ApiError. */
async function authorised(method: Method, path: string, body?: unknown, signal?: AbortSignal): Promise<Response> {
  let response = await send(method, path, body, signal);
  if (response.status === 401 && !path.startsWith("/auth/")) {
    if (await refreshOnce()) {
      response = await send(method, path, body, signal);
    }
    if (response.status === 401) {
      onSessionLost();
    }
  }
  if (!response.ok) {
    throw new ApiError(response.status, await errorMessage(response));
  }
  return response;
}

async function request<T>(method: Method, path: string, body?: unknown): Promise<T> {
  const response = await authorised(method, path, body);
  return response.status === 204 ? (undefined as T) : ((await response.json()) as T);
}

const get = <T>(path: string) => request<T>("GET", path);
const post = <T>(path: string, body?: unknown) => request<T>("POST", path, body);

async function errorMessage(response: Response): Promise<string> {
  try {
    const { error } = (await response.json()) as { error?: unknown };
    if (typeof error === "string") {
      return error;
    }
  } catch {
    // Not our JSON: the development server answers this way when the gateway is down.
  }
  return "Something went wrong on the server. Try again.";
}

export const api = {
  me: () => get<User>("/me"),
  login: (username: string, password: string) => post<User>("/auth/login", { username, password }),
  authOptions: () => get<AuthOptions>("/auth/options"),
  // The public demo's shared account: no password is sent, because nobody knows it.
  demoLogin: () => post<User>("/auth/demo-login"),
  logout: () => post<void>("/auth/logout"),
  incidents: () => get<IncidentSummary[]>("/incidents"),
  incident: (id: number) => get<IncidentDetail>(`/incidents/${id}`),
  decide: (id: number, decision: "approve" | "reject") => post<Action>(`/actions/${id}/decision`, { decision }),
  feedback: (incidentId: number) => get<Feedback[]>(`/incidents/${incidentId}/feedback`),
  giveFeedback: (incidentId: number, label: FeedbackLabel) =>
    post<Feedback[]>(`/incidents/${incidentId}/feedback`, { label }),
  feedbackSummary: () => get<FeedbackSummary>("/feedback/summary"),
  toReview: () => get<ToReview[]>("/feedback/review"),
  auditCheck: () => get<AuditCheck>("/audit/verify"),
  /** The demo buttons. Names that are not plain lowercase words are dropped: they become part of a URL. */
  demoScenarios: async () =>
    (await get<DemoScenario[]>("/demo/scenarios")).filter((scenario) => SCENARIO_NAME.test(scenario.name)),
  /** Fires a demo scenario. Only its name is sent; the gateway submits its own copy. */
  runScenario: (name: string) => {
    if (!SCENARIO_NAME.test(name)) {
      return Promise.reject(new ApiError(0, "That is not a demo scenario."));
    }
    return post<IncidentDetail>(`/demo/${name}`);
  },
  /** Starts a red-team run: the trick email, investigated by a scripted, hijacked model. */
  startRedTeam: () => post<IncidentDetail>("/red-team"),
  redTeamScorecard: (incidentId: number) => get<RedTeamCard>(`/red-team/${incidentId}`),
  /** The live feed (ADR-49): an open response that the gateway keeps adding to. */
  openFeed: async (signal: AbortSignal) => {
    const response = await authorised("GET", "/incidents/events", undefined, signal);
    if (!response.body) {
      throw new ApiError(0, "Live updates are not available in this browser.");
    }
    return response.body;
  },
};
