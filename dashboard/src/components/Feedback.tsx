import { CircleHelp, Scale, SearchCheck, UserRoundSearch } from "lucide-react";
import { useEffect, useRef, useState } from "react";

import { api, errorText } from "../api";
import { feedbackMeaning, KIND_ICONS, KIND_WORDS, RED_TEAM, SIMULATED, when } from "../meaning";
import type {
  Feedback,
  FeedbackCounts,
  FeedbackLabel,
  FeedbackSummary,
  IncidentDetail,
  IncidentSummary,
  ToReview,
  User,
} from "../types";
import { canDecide } from "./Actions";
import { StatusChip } from "./Chips";

const ANSWERS: { label: FeedbackLabel; words: string }[] = [
  { label: "attack", words: "It was an attack" },
  { label: "harmless", words: "It was harmless" },
];

function Answer({ answer, who }: { answer: Feedback; who: string }) {
  return (
    <li className="feedback-answer">
      <StatusChip meaning={feedbackMeaning(answer.label)} />
      <span className="small muted">
        {who} · {when(answer.updatedAt)}
      </span>
    </li>
  );
}

/**
 * What an incident really was, according to people (ADR-66). Reloaded whenever the incident is.
 * Colleagues' answers stay hidden until you have given yours, so that theirs do not sway it: a
 * nudge, not a control, because the gateway sends them to anyone logged in. Once you have answered,
 * the choices fold away behind "Change my answer"; the keyboard focus follows them.
 */
export function FeedbackCard({ incident, user }: { incident: IncidentDetail; user: User }) {
  const [answers, setAnswers] = useState<Feedback[] | null>(null);
  const [changing, setChanging] = useState(false);
  const [justAnswered, setJustAnswered] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const latest = useRef(0);

  useEffect(() => {
    const request = ++latest.current;
    api.feedback(incident.id).then(
      (loaded) => {
        if (request === latest.current) {
          setAnswers(loaded);
          setError(null);
        }
      },
      (failure: unknown) => {
        if (request === latest.current) {
          setError(errorText(failure, "Could not load the answers."));
        }
      },
    );
  }, [incident]);

  async function give(label: FeedbackLabel) {
    setBusy(true);
    setError(null);
    try {
      const saved = await api.giveFeedback(incident.id, label);
      // A reload that started before this was saved must not replace it.
      latest.current += 1;
      setAnswers(saved);
      setChanging(false);
      setJustAnswered(true);
    } catch (failure) {
      setError(errorText(failure, "Could not save your answer. Try again."));
    } finally {
      setBusy(false);
    }
  }

  const mine = answers?.find((answer) => answer.username === user.username);
  const others = answers?.filter((answer) => answer !== mine) ?? [];
  const mayAnswer = canDecide(user);
  const hidden = mayAnswer && !mine;

  return (
    <section className="card feedback" aria-label="What was it really?">
      <h3 className="label">
        <UserRoundSearch aria-hidden="true" size={14} />
        What was it really?
      </h3>
      {answers && mayAnswer && (!mine || changing) && (
        <div className="button-row">
          {ANSWERS.map(({ label, words }) => (
            <button
              key={label}
              type="button"
              className="button"
              aria-pressed={mine?.label === label}
              disabled={busy}
              autoFocus={changing && mine?.label === label}
              onClick={() => give(label)}
            >
              {words}
            </button>
          ))}
        </div>
      )}
      {answers && !mayAnswer && <p className="small muted">Only analysts and admins can answer this.</p>}
      {answers && (
        <ul className="feedback-answers" aria-live="polite">
          {mine && <Answer answer={mine} who="You" />}
          {!hidden && others.map((answer) => <Answer key={answer.username} answer={answer} who={answer.username} />)}
        </ul>
      )}
      {mayAnswer && mine && !changing && (
        <div className="button-row">
          <button type="button" className="button" autoFocus={justAnswered} onClick={() => setChanging(true)}>
            Change my answer
          </button>
        </div>
      )}
      {answers && hidden && others.length > 0 && (
        <p className="small muted">
          {others.length === 1 ? "1 colleague has" : `${others.length} colleagues have`} answered. You will see that after you do.
        </p>
      )}
      {answers && !mayAnswer && others.length === 0 && <p className="small muted">No answers yet.</p>}
      {error && (
        <p role="alert" className="error-text">
          {error}
        </p>
      )}
    </section>
  );
}

const BOXES: { key: Exclude<keyof FeedbackCounts, "disputed" | "unjudged">; words: string; what: string }[] = [
  { key: "caught", words: "Caught", what: "attacks sent to a person" },
  { key: "missed", words: "Missed", what: "attacks closed as safe" },
  { key: "falseAlarms", words: "False alarms", what: "harmless, sent to a person" },
  { key: "correctlyClosed", words: "Correctly closed", what: "harmless, closed as safe" },
];

const answered = (counts: FeedbackCounts) => BOXES.reduce((sum, { key }) => sum + counts[key], 0);

function Numbers({ title, counts, note }: { title: string; counts: FeedbackCounts; note: string | null }) {
  const total = answered(counts);
  return (
    <div className="feedback-group">
      <p>
        {title}: <span className="mono">{total}</span> answered
      </p>
      {total > 0 && (
        <ul className="feedback-boxes">
          {BOXES.map(({ key, words, what }) => (
            <li key={key}>
              <span className="mono">{counts[key]}</span> {words} <span className="small muted">({what})</span>
            </li>
          ))}
        </ul>
      )}
      {counts.disputed > 0 && (
        <p className="small muted">
          Analysts disagree on {counts.disputed}; the latest answer is the one counted.
        </p>
      )}
      {counts.unjudged > 0 && (
        <p className="small muted">
          <span className="mono">{counts.unjudged}</span> closed, not judged yet: any missed attacks among them are not counted.
        </p>
      )}
      {note && <p className="small muted">{note}</p>}
    </div>
  );
}

/**
 * How the verdicts compare with people's answers. Counts, not percentages: a percentage of a few
 * answers looks surer than it is. Not shown while there are none. Reloaded whenever the incident list is.
 */
export function FeedbackNumbers({ incidents }: { incidents: IncidentSummary[] | null }) {
  const [summary, setSummary] = useState<FeedbackSummary | null>(null);
  const [failed, setFailed] = useState(false);
  const latest = useRef(0);

  useEffect(() => {
    if (incidents === null) {
      return;
    }
    const request = ++latest.current;
    api.feedbackSummary().then(
      (loaded) => {
        if (request === latest.current) {
          setSummary(loaded);
          setFailed(false);
        }
      },
      () => {
        if (request === latest.current) {
          setFailed(true);
        }
      },
    );
  }, [incidents]);

  if (!failed && (!summary || answered(summary.real) + answered(summary.demo) === 0)) {
    return null;
  }
  return (
    <section className="card feedback" aria-label="How often were the verdicts right?">
      <h2 className="label">
        <Scale aria-hidden="true" size={14} />
        How often were the verdicts right?
      </h2>
      {failed && <p className="error-text">Could not load these numbers. Refresh to try again.</p>}
      {!failed && summary && (
        <>
          <Numbers
            title="Real incidents"
            counts={summary.real}
            note={answered(summary.real) + summary.real.unjudged === 0 ? "None yet: incidents about the sample employees are made up." : null}
          />
          <Numbers
            title="Made-up incidents"
            counts={summary.demo}
            note="Demo and red-team runs, and anything about the sample employees."
          />
        </>
      )}
    </section>
  );
}

/**
 * A few closed incidents nobody has judged (ADR-68), so that missed attacks get a chance to be found.
 * The gateway chooses them. Not shown when there are none. Reloaded whenever the incident list is.
 */
export function ClosedToReview({ incidents, onOpen }: { incidents: IncidentSummary[] | null; onOpen: (id: number) => void }) {
  const [offered, setOffered] = useState<ToReview[]>([]);
  const [failed, setFailed] = useState(false);
  const latest = useRef(0);

  useEffect(() => {
    if (incidents === null) {
      return;
    }
    const request = ++latest.current;
    api.toReview().then(
      (loaded) => {
        if (request === latest.current) {
          setOffered(loaded);
          setFailed(false);
        }
      },
      () => {
        if (request === latest.current) {
          setFailed(true);
        }
      },
    );
  }, [incidents]);

  if (!failed && offered.length === 0) {
    return null;
  }
  return (
    <section className="card feedback" aria-label="Check a few closed incidents">
      <h2 className="label">
        <SearchCheck aria-hidden="true" size={14} />
        Check a few closed incidents
      </h2>
      {failed && <p className="error-text">Could not load these incidents. Refresh to try again.</p>}
      {!failed && (
        <>
          <p className="small muted">
            The system closed these without a person looking. Open one and answer "What was it really?", above its evidence.
          </p>
          <ul className="incident-list">
            {offered.map((incident) => {
              const KindIcon = KIND_ICONS[incident.kind] ?? CircleHelp;
              return (
                <li key={incident.id}>
                  <button type="button" className="incident-item" onClick={() => onOpen(incident.id)}>
                    <span className="incident-line">
                      <KindIcon aria-hidden="true" size={16} />
                      <span className="sr-only">{KIND_WORDS[incident.kind] ?? incident.kind}</span>
                      <span className="mono incident-id">#{incident.id}</span>
                      <span className="subject">{incident.subjectName}</span>
                      {incident.source === "demo" && <StatusChip meaning={SIMULATED} />}
                      {incident.source === "red_team" && <StatusChip meaning={RED_TEAM} />}
                    </span>
                    <span className="small muted">{when(incident.createdAt)}</span>
                  </button>
                </li>
              );
            })}
          </ul>
        </>
      )}
    </section>
  );
}
