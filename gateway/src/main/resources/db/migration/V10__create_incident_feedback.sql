-- What an analyst says an incident really was (step 25a, ADR-66): an attack, or harmless.
-- Compared with the verdict, these answers measure accuracy on real decisions rather than on
-- made-up examples. One answer per analyst per incident: a changed mind replaces it, and every
-- answer is in the audit log, so the history is kept there. No free text, on purpose.
CREATE TABLE incident_feedback (
    incident_id  BIGINT      NOT NULL REFERENCES incidents (id) ON DELETE CASCADE,
    user_id      BIGINT      NOT NULL REFERENCES app_users (id) ON DELETE CASCADE,
    label        VARCHAR(8)  NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT pk_incident_feedback PRIMARY KEY (incident_id, user_id),
    CONSTRAINT ck_incident_feedback_label CHECK (label IN ('attack', 'harmless'))
);

CREATE INDEX ix_incident_feedback_user_id ON incident_feedback (user_id);
