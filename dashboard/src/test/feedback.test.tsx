import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

import { App } from "../App";
import { ClosedToReview, FeedbackCard, FeedbackNumbers } from "../components/Feedback";
import type { Feedback, FeedbackCounts, FeedbackSummary, IncidentDetail, ToReview, User } from "../types";
import { analyst, fakeGateway, incident, liveFeed, loggedInAs, summary, viewer } from "./fixtures";

const at = "2026-11-30T10:00:00Z";
const mine: Feedback = { username: "test.analyst", label: "attack", updatedAt: at };
const colleague: Feedback = { username: "other.analyst", label: "harmless", updatedAt: at };

const ANSWERS = "GET /api/incidents/57/feedback";
const GIVE = "POST /api/incidents/57/feedback";

const card = () => screen.getByRole("region", { name: "What was it really?" });
const attack = () => within(card()).findByRole("button", { name: "It was an attack" });
const harmless = () => within(card()).findByRole("button", { name: "It was harmless" });
const change = () => within(card()).findByRole("button", { name: "Change my answer" });
const buttons = () => within(card()).queryAllByRole("button").map((button) => button.textContent);

function showCard(answers: Feedback[], user: User = analyst, more: Parameters<typeof fakeGateway>[0] = {}) {
  const gateway = fakeGateway({ [ANSWERS]: { status: 200, body: answers }, ...more });
  const view = render(<FeedbackCard incident={incident} user={user} />);
  return { gateway, view };
}

describe("saying what an incident really was", () => {
  it("asks on the incident's page, above the tabs, on every tab", async () => {
    fakeGateway(loggedInAs(analyst));
    window.location.hash = "#/incidents/57";
    render(<App />);

    await screen.findByRole("region", { name: "What was it really?" });
    expect(await attack()).toHaveAttribute("aria-pressed", "false");
    expect(card().compareDocumentPosition(screen.getByRole("tablist"))).toBe(Node.DOCUMENT_POSITION_FOLLOWING);
    await userEvent.setup().click(screen.getByRole("tab", { name: /^Reports/ }));
    expect(card()).toBeInTheDocument();
  });

  it("does not ask before there is a verdict", async () => {
    const running: IncidentDetail = { ...incident, status: "investigating", verdict: null };
    const gateway = fakeGateway(loggedInAs(analyst, running));
    window.location.hash = "#/incidents/57";
    render(<App />);

    await screen.findByRole("heading", { name: /#57/ });
    expect(screen.queryByRole("region", { name: "What was it really?" })).toBeNull();
    expect(gateway.mock.calls.map(([url]) => url)).not.toContain("/api/incidents/57/feedback");
  });

  it.each([
    ["It was an attack", "attack", "Attack"],
    ["It was harmless", "harmless", "Harmless"],
  ] as const)("saves '%s' at once and marks it as yours", async (button, label, word) => {
    const { gateway } = showCard([], analyst, { [GIVE]: { status: 200, body: [{ ...mine, label }] } });

    await userEvent.setup().click(await within(card()).findByRole("button", { name: button }));

    expect(await within(card()).findByText(word)).toBeInTheDocument();
    expect(within(card()).getByText(/^You · /)).toBeInTheDocument();
    expect(buttons()).toEqual(["Change my answer"]);
    expect(await change()).toHaveFocus();
    const sent = gateway.mock.calls.filter(([, init]) => init?.method === "POST");
    expect(sent).toHaveLength(1);
    expect(sent[0][1]?.body).toBe(JSON.stringify({ label }));
  });

  it("lets you change your answer", async () => {
    showCard([mine], analyst, { [GIVE]: { status: 200, body: [{ ...mine, label: "harmless" }] } });
    const user = userEvent.setup();
    await user.click(await change());
    expect(buttons()).toEqual(["It was an attack", "It was harmless"]);
    expect(await attack()).toHaveAttribute("aria-pressed", "true");
    expect(await attack()).toHaveFocus();
    expect(await harmless()).toHaveAttribute("aria-pressed", "false");

    await user.click(await harmless());

    expect(await within(card()).findByText("Harmless")).toBeInTheDocument();
    expect(within(card()).queryByText("Attack")).toBeNull();
    expect(buttons()).toEqual(["Change my answer"]);
    expect(within(card()).getAllByText(/^You · /)).toHaveLength(1);
  });

  it("folds away again when you keep the same answer", async () => {
    showCard([mine], analyst, { [GIVE]: { status: 200, body: [mine] } });
    const user = userEvent.setup();
    await user.click(await change());

    await user.click(await attack());

    expect(await change()).toHaveFocus();
    expect(buttons()).toEqual(["Change my answer"]);
  });

  it("does not take the focus just because an incident you answered opens", async () => {
    showCard([mine]);

    expect(await change()).not.toHaveFocus();
  });

  it("keeps your earlier answer and shows why when saving fails", async () => {
    showCard([mine], analyst, { [GIVE]: { status: 409, body: { error: "This incident has no verdict yet" } } });

    const user = userEvent.setup();
    await user.click(await change());
    await user.click(await harmless());

    expect(await screen.findByRole("alert")).toHaveTextContent("This incident has no verdict yet");
    expect(within(card()).getByText("Attack")).toBeInTheDocument();
    expect(await attack()).toHaveAttribute("aria-pressed", "true");
    expect(await harmless()).toBeEnabled();
  });

  it("cannot be clicked twice while saving", async () => {
    let finish: (response: Response) => void = () => {};
    const { gateway } = showCard([]);
    const answer = gateway.getMockImplementation()!;
    gateway.mockImplementation((url, init) =>
      init?.method === "POST" ? new Promise((resolve) => (finish = resolve)) : answer(url, init),
    );
    const user = userEvent.setup();
    await user.click(await attack());

    expect(await attack()).toBeDisabled();
    expect(await harmless()).toBeDisabled();
    await user.click(await harmless());
    expect(gateway.mock.calls.filter(([, init]) => init?.method === "POST")).toHaveLength(1);

    finish(new Response(JSON.stringify([mine]), { status: 200 }));
    expect(await change()).toBeEnabled();
  });

  it("a reload that started before the save does not undo it", async () => {
    let finishReload: (response: Response) => void = () => {};
    const { gateway, view } = showCard([], analyst, { [GIVE]: { status: 200, body: [mine] } });
    await attack();
    const answer = gateway.getMockImplementation()!;
    gateway.mockImplementation((url, init) =>
      init?.method === "GET" ? new Promise((resolve) => (finishReload = resolve)) : answer(url, init),
    );
    view.rerender(<FeedbackCard incident={{ ...incident }} user={analyst} />);

    await userEvent.setup().click(await attack());
    await change();
    finishReload(new Response("[]", { status: 200 }));
    await new Promise((resolve) => setTimeout(resolve, 20));

    expect(buttons()).toEqual(["Change my answer"]);
  });

  it("says so when the answers cannot be loaded, and offers no buttons", async () => {
    showCard([], analyst, { [ANSWERS]: { status: 500, body: { error: "Something went wrong" } } });

    expect(await screen.findByRole("alert")).toHaveTextContent("Something went wrong");
    expect(within(card()).queryByRole("button")).toBeNull();
  });
});

describe("colleagues' answers", () => {
  it("stay hidden until you have given yours, without saying which way they went", async () => {
    showCard([colleague], analyst, { [GIVE]: { status: 200, body: [colleague, mine] } });

    expect(await within(card()).findByText(/^1 colleague has answered/)).toBeInTheDocument();
    expect(card()).not.toHaveTextContent("other.analyst");
    expect(within(card()).queryByText("Harmless")).toBeNull();

    await userEvent.setup().click(await attack());

    expect(await within(card()).findByText(/^other\.analyst · /)).toBeInTheDocument();
    expect(within(card()).getByText("Harmless")).toBeInTheDocument();
    expect(card()).not.toHaveTextContent("colleague");
  });

  it("are counted when there are several", async () => {
    showCard([colleague, { ...colleague, username: "third.analyst" }]);

    expect(await within(card()).findByText(/^2 colleagues have answered/)).toBeInTheDocument();
  });

  it("are shown to viewers, who cannot answer", async () => {
    showCard([colleague], viewer);

    expect(await within(card()).findByText(/^other\.analyst · /)).toBeInTheDocument();
    expect(within(card()).getByText("Only analysts and admins can answer this.")).toBeInTheDocument();
    expect(within(card()).queryByRole("button")).toBeNull();
  });

  it("a viewer is told when there are none", async () => {
    showCard([], viewer);

    expect(await within(card()).findByText("No answers yet.")).toBeInTheDocument();
  });

  it("admins may answer", async () => {
    showCard([], { username: "test.admin", role: "ADMIN" });

    expect(await attack()).toBeEnabled();
  });

  it("appear by themselves when the live feed says the incident changed", async () => {
    const feed = liveFeed();
    let answers: Feedback[] = [mine];
    fakeGateway({
      ...loggedInAs(analyst),
      "GET /api/incidents/events": feed.route,
      [ANSWERS]: () => ({ status: 200, body: answers }),
    });
    window.location.hash = "#/incidents/57";
    render(<App />);
    await within(await screen.findByRole("region", { name: "What was it really?" })).findByText(/^You · /);
    await waitFor(() => expect(feed.connections).toBe(1));

    answers = [mine, colleague];
    feed.send("event: incident\ndata: 57\n\n");

    expect(await within(card()).findByText(/^other\.analyst · /)).toBeInTheDocument();
  });

  it("are shown as plain text, whatever they contain", async () => {
    const hostile = "<img src=x onerror=alert(1)>";
    const { view } = showCard([mine, { username: hostile, label: "<b>x</b>" as Feedback["label"], updatedAt: at }]);

    expect(await within(card()).findByText(`${hostile} ·`, { exact: false })).toBeInTheDocument();
    expect(within(card()).getByText("Unknown")).toBeInTheDocument();
    expect(view.container.querySelector("img, b")).toBeNull();
  });
});

describe("how often the verdicts were right", () => {
  const none: FeedbackCounts = { caught: 0, missed: 0, falseAlarms: 0, correctlyClosed: 0, disputed: 0, unjudged: 0 };
  const some: FeedbackCounts = { caught: 5, missed: 1, falseAlarms: 2, correctlyClosed: 4, disputed: 1, unjudged: 0 };
  const numbers = () => screen.findByRole("region", { name: "How often were the verdicts right?" });

  function showNumbers(body: FeedbackSummary) {
    fakeGateway({ "GET /api/feedback/summary": { status: 200, body } });
    render(<FeedbackNumbers incidents={[summary]} />);
  }

  it("is on the Overview, between the figures and the incidents", async () => {
    fakeGateway({ ...loggedInAs(analyst), "GET /api/feedback/summary": { status: 200, body: { real: some, demo: none } } });
    render(<App />);

    const panel = await numbers();
    const figures = screen.getByRole("list", { name: "At a glance" });
    expect(figures.compareDocumentPosition(panel)).toBe(Node.DOCUMENT_POSITION_FOLLOWING);
    const list = screen.getByRole("region", { name: "Incidents" });
    expect(list.compareDocumentPosition(panel)).toBe(Node.DOCUMENT_POSITION_PRECEDING);
  });

  it("is not shown while there are no answers", async () => {
    const gateway = fakeGateway(loggedInAs(analyst));
    render(<App />);

    await waitFor(() => expect(gateway.mock.calls.map(([url]) => url)).toContain("/api/feedback/summary"));
    await screen.findByText("Sara Khan");
    expect(screen.queryByRole("region", { name: "How often were the verdicts right?" })).toBeNull();
  });

  it("puts each count in its own box, and adds them up", async () => {
    showNumbers({ real: some, demo: none });

    const panel = await numbers();
    expect(panel).toHaveTextContent("Real incidents: 12 answered");
    expect(within(panel).getAllByRole("listitem").map((item) => item.textContent)).toEqual([
      "5 Caught (attacks sent to a person)",
      "1 Missed (attacks closed as safe)",
      "2 False alarms (harmless, sent to a person)",
      "4 Correctly closed (harmless, closed as safe)",
    ]);
    expect(panel).toHaveTextContent("Analysts disagree on 1; the latest answer is the one counted.");
    expect(panel.textContent).not.toContain("%");
    expect(panel).not.toHaveTextContent("None yet");
    expect(panel).not.toHaveTextContent("not judged yet");
  });

  it("keeps made-up incidents apart", async () => {
    showNumbers({ real: none, demo: { ...none, caught: 3 } });

    const panel = await numbers();
    expect(panel).toHaveTextContent("Real incidents: 0 answered");
    expect(panel).toHaveTextContent("Made-up incidents: 3 answered");
    expect(panel).toHaveTextContent("None yet: incidents about the sample employees are made up.");
    expect(panel).toHaveTextContent("Demo and red-team runs, and anything about the sample employees.");
    expect(within(panel).getAllByRole("listitem")).toHaveLength(4);
    expect(panel).not.toHaveTextContent("disagree");
  });

  it("says how many closed incidents nobody has judged, each group its own", async () => {
    showNumbers({ real: { ...none, unjudged: 4 }, demo: { ...some, unjudged: 38 } });

    const panel = await numbers();
    const lines = within(panel).getAllByText(/not judged yet/).map((line) => line.textContent);
    expect(lines).toEqual([
      "4 closed, not judged yet: any missed attacks among them are not counted.",
      "38 closed, not judged yet: any missed attacks among them are not counted.",
    ]);
    expect(panel).not.toHaveTextContent("None yet");
  });

  it("says so when the numbers cannot be loaded", async () => {
    fakeGateway({ "GET /api/feedback/summary": { status: 500, body: { error: "x" } } });
    render(<FeedbackNumbers incidents={[summary]} />);

    expect(await numbers()).toHaveTextContent("Could not load these numbers.");
  });

  it("reloads with the incident list", async () => {
    const answer = vi.fn(() => ({ status: 200, body: { real: none, demo: none } }));
    fakeGateway({ "GET /api/feedback/summary": answer });
    const { rerender } = render(<FeedbackNumbers incidents={null} />);
    expect(answer).not.toHaveBeenCalled();

    rerender(<FeedbackNumbers incidents={[summary]} />);
    await waitFor(() => expect(answer).toHaveBeenCalledTimes(1));
    rerender(<FeedbackNumbers incidents={[{ ...summary }]} />);
    await waitFor(() => expect(answer).toHaveBeenCalledTimes(2));
  });
});

describe("checking a few closed incidents", () => {
  const REVIEW = "GET /api/feedback/review";
  const NAME = "Check a few closed incidents";
  const one: ToReview = { id: 57, kind: "email", subjectName: "Sara Khan", source: "api", createdAt: at };
  const two: ToReview = { id: 12, kind: "call_transcript", subjectName: "Arjun Mehta", source: "demo", createdAt: at };
  const three: ToReview = { id: 31, kind: "login", subjectName: "Priya Sharma", source: "red_team", createdAt: at };
  const panel = () => screen.findByRole("region", { name: NAME });

  it("is on the Overview, after the numbers and before the incidents", async () => {
    fakeGateway({
      ...loggedInAs(analyst),
      [REVIEW]: { status: 200, body: [one] },
      "GET /api/feedback/summary": {
        status: 200,
        body: { real: { caught: 1, missed: 0, falseAlarms: 0, correctlyClosed: 0, disputed: 0, unjudged: 1 }, demo: { caught: 0, missed: 0, falseAlarms: 0, correctlyClosed: 0, disputed: 0, unjudged: 0 } },
      },
    });
    render(<App />);

    const review = await panel();
    const numbers = await screen.findByRole("region", { name: "How often were the verdicts right?" });
    expect(numbers.compareDocumentPosition(review)).toBe(Node.DOCUMENT_POSITION_FOLLOWING);
    expect(screen.getByRole("region", { name: "Incidents" }).compareDocumentPosition(review)).toBe(Node.DOCUMENT_POSITION_PRECEDING);
  });

  it("shows what the gateway chose, in its order, without a verdict", async () => {
    fakeGateway({ [REVIEW]: { status: 200, body: [one, two, three] } });
    render(<ClosedToReview incidents={[summary]} onOpen={() => {}} />);

    expect(await panel()).toHaveTextContent('answer "What was it really?", above its evidence');
    const names = within(await panel()).getAllByRole("button").map((button) => button.textContent);
    expect(names[0]).toContain("Email#57Sara Khan");
    expect(names[0]).not.toContain("Simulated");
    expect(names[1]).toContain("Phone call#12Arjun MehtaSimulated");
    expect(names[2]).toContain("Sign-ins#31Priya SharmaRed team");
    expect(names).toHaveLength(3);
  });

  it("opens an incident where it can be judged", async () => {
    fakeGateway({ ...loggedInAs(analyst), [REVIEW]: { status: 200, body: [one] } });
    render(<App />);

    await userEvent.setup().click(within(await panel()).getByRole("button"));

    expect(window.location.hash).toBe("#/incidents/57");
    expect(await attack()).toBeInTheDocument();
  });

  it("offers another once one is judged", async () => {
    let body = [one, two];
    fakeGateway({ [REVIEW]: () => ({ status: 200, body }) });
    const { rerender } = render(<ClosedToReview incidents={[summary]} onOpen={() => {}} />);
    await panel();

    body = [two, three];
    rerender(<ClosedToReview incidents={[{ ...summary }]} onOpen={() => {}} />);

    await waitFor(() => expect(screen.queryByText("#57")).toBeNull());
    expect(screen.getByText("#31")).toBeInTheDocument();
  });

  it("is gone when there is nothing left to judge", async () => {
    let body = [one];
    fakeGateway({ [REVIEW]: () => ({ status: 200, body }) });
    const { rerender } = render(<ClosedToReview incidents={[summary]} onOpen={() => {}} />);
    await panel();

    body = [];
    rerender(<ClosedToReview incidents={[{ ...summary }]} onOpen={() => {}} />);

    await waitFor(() => expect(screen.queryByRole("region", { name: NAME })).toBeNull());
  });

  it("is neither shown to viewers nor asked for", async () => {
    const gateway = fakeGateway({ ...loggedInAs(viewer), [REVIEW]: { status: 200, body: [one] } });
    render(<App />);

    await waitFor(() => expect(gateway.mock.calls.map(([url]) => url)).toContain("/api/feedback/summary"));
    await screen.findByText("Sara Khan");
    expect(screen.queryByRole("region", { name: NAME })).toBeNull();
    expect(gateway.mock.calls.map(([url]) => url)).not.toContain("/api/feedback/review");
  });

  it("says so when they cannot be loaded", async () => {
    fakeGateway({ [REVIEW]: { status: 500, body: { error: "x" } } });
    render(<ClosedToReview incidents={[summary]} onOpen={() => {}} />);

    expect(await panel()).toHaveTextContent("Could not load these incidents.");
  });

  it("waits for the incident list, and ignores an answer that arrives late", async () => {
    const finish: ((response: Response) => void)[] = [];
    const gateway = fakeGateway({});
    gateway.mockImplementation(() => new Promise((resolve) => finish.push(resolve)));
    const { rerender } = render(<ClosedToReview incidents={null} onOpen={() => {}} />);
    expect(finish).toHaveLength(0);
    rerender(<ClosedToReview incidents={[summary]} onOpen={() => {}} />);
    rerender(<ClosedToReview incidents={[{ ...summary }]} onOpen={() => {}} />);
    await waitFor(() => expect(finish).toHaveLength(2));

    finish[1](new Response(JSON.stringify([two]), { status: 200 }));
    await screen.findByText("#12");
    finish[0](new Response(JSON.stringify([one]), { status: 200 }));
    await new Promise((resolve) => setTimeout(resolve, 20));

    expect(screen.queryByText("#57")).toBeNull();
  });

  it("shows everything as plain text, whatever it contains", async () => {
    const hostile = "<img src=x onerror=alert(1)>";
    fakeGateway({ [REVIEW]: { status: 200, body: [{ ...one, subjectName: hostile, kind: "<b>x</b>" }] } });
    const { container } = render(<ClosedToReview incidents={[summary]} onOpen={() => {}} />);

    expect(within(await panel()).getByText(hostile)).toBeInTheDocument();
    expect(container.querySelector("img, b")).toBeNull();
  });
});
