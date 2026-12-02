package com.securityanalyst.gateway.feedback;

import java.time.Instant;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowCallbackHandler;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.securityanalyst.gateway.audit.AuditLog;
import com.securityanalyst.gateway.auth.AuthenticatedUser;
import com.securityanalyst.gateway.common.ApiException;
import com.securityanalyst.gateway.identity.DemoIdentities;

/**
 * What analysts say incidents really were (step 25a, ADR-66), and how that compares with the
 * verdicts. An incident counts as flagged when it was sent to a person (any status but closed),
 * the same decision the evaluation measures (ADR-53).
 */
@Service
public class FeedbackService {

    /** One analyst's answer about one incident. */
    public record View(String username, String label, Instant updatedAt) {
    }

    /**
     * Where the verdicts and the analysts' answers meet, for one group of incidents. Unjudged: closed
     * by the system, and nobody has said what they really were, so "missed" cannot know about them.
     */
    public record Counts(int caught, int missed, int falseAlarms, int correctlyClosed, int disputed, int unjudged) {

        static final Counts NONE = new Counts(0, 0, 0, 0, 0, 0);
    }

    /** A closed incident nobody has judged yet. */
    public record ToReview(Long id, String kind, String subjectName, String source, Instant createdAt) {
    }

    /**
     * Real incidents apart from made-up ones. Real: submitted through the API, about someone who is not
     * one of the fictional employees. Made up: everything else (ADR-67).
     */
    public record Summary(Counts real, Counts demo) {
    }

    private final JdbcTemplate jdbc;
    private final AuditLog audit;

    public FeedbackService(JdbcTemplate jdbc, AuditLog audit) {
        this.jdbc = jdbc;
        this.audit = audit;
    }

    /**
     * Records (or changes) the person's answer. Answering the same again changes nothing and adds no
     * audit entry; a different answer replaces the old one, and the audit log keeps both.
     */
    @Transactional
    public List<View> record(Long incidentId, String label, AuthenticatedUser user) {
        String verdict = verdictOf(incidentId);
        if (verdict == null) {
            throw new ApiException(HttpStatus.CONFLICT, "This incident has no verdict yet");
        }
        int changed = jdbc.update("""
                INSERT INTO incident_feedback (incident_id, user_id, label) VALUES (?, ?, ?)
                ON CONFLICT (incident_id, user_id) DO UPDATE SET label = EXCLUDED.label, updated_at = now()
                WHERE incident_feedback.label <> EXCLUDED.label""", incidentId, user.id(), label);
        if (changed > 0) {
            audit.record(user.username(), "feedback.recorded", incidentId, Map.of("label", label, "verdict", verdict));
        }
        return answers(incidentId);
    }

    /** Every analyst's answer about the incident, oldest first. */
    @Transactional(readOnly = true)
    public List<View> forIncident(Long incidentId) {
        verdictOf(incidentId);
        return answers(incidentId);
    }

    /**
     * The four boxes (caught, missed, false alarm, correctly closed), counting each incident once by
     * its latest answer; how many incidents analysts disagree about; and how many closed ones nobody
     * has judged.
     */
    @Transactional(readOnly = true)
    public Summary summary() {
        Map<String, Counts> groups = new HashMap<>();
        // One "?" for each fictional employee; their names go in as parameters.
        String placeholders = String.join(", ", Collections.nCopies(DemoIdentities.IDENTITIES.size(), "?"));
        jdbc.query("""
                WITH latest AS (
                    SELECT DISTINCT ON (incident_id) incident_id, label
                    FROM incident_feedback ORDER BY incident_id, updated_at DESC, user_id DESC
                ), disputed AS (
                    SELECT incident_id FROM incident_feedback GROUP BY incident_id HAVING count(DISTINCT label) > 1
                )
                SELECT CASE WHEN i.source = 'api' AND i.subject_identity NOT IN (%s) THEN 'real' ELSE 'demo' END AS grp,
                       count(*) FILTER (WHERE l.label = 'attack' AND i.status <> 'closed') AS caught,
                       count(*) FILTER (WHERE l.label = 'attack' AND i.status = 'closed') AS missed,
                       count(*) FILTER (WHERE l.label = 'harmless' AND i.status <> 'closed') AS false_alarms,
                       count(*) FILTER (WHERE l.label = 'harmless' AND i.status = 'closed') AS correctly_closed,
                       count(d.incident_id) AS disputed,
                       count(*) FILTER (WHERE l.label IS NULL AND i.status = 'closed') AS unjudged
                FROM incidents i JOIN verdicts v ON v.incident_id = i.id
                LEFT JOIN latest l ON l.incident_id = i.id
                LEFT JOIN disputed d ON d.incident_id = i.id
                GROUP BY grp""".formatted(placeholders), (RowCallbackHandler) rs -> {
            groups.put(rs.getString("grp"), new Counts(rs.getInt("caught"), rs.getInt("missed"),
                    rs.getInt("false_alarms"), rs.getInt("correctly_closed"), rs.getInt("disputed"),
                    rs.getInt("unjudged")));
        }, DemoIdentities.IDENTITIES.toArray());
        return new Summary(groups.getOrDefault("real", Counts.NONE), groups.getOrDefault("demo", Counts.NONE));
    }

    /**
     * A few closed incidents nobody has judged, so that missed attacks get a chance to be found (ADR-68).
     * The order is shuffled but fixed (by a hash of the number): a fresh shuffle for each request would
     * let people refresh until an incident looked interesting, and the sample would no longer be fair.
     */
    @Transactional(readOnly = true)
    public List<ToReview> review() {
        return jdbc.query("""
                SELECT i.id, i.kind, m.display_name, i.source, i.created_at
                FROM incidents i JOIN verdicts v ON v.incident_id = i.id
                JOIN monitored_identities m ON m.identity = i.subject_identity
                WHERE i.status = 'closed'
                  AND NOT EXISTS (SELECT 1 FROM incident_feedback f WHERE f.incident_id = i.id)
                ORDER BY md5(i.id::text) LIMIT 3""",
                (rs, row) -> new ToReview(rs.getLong("id"), rs.getString("kind"), rs.getString("display_name"),
                        rs.getString("source"), rs.getTimestamp("created_at").toInstant()));
    }

    /** The incident's verdict, null while there is none; 404 when the incident does not exist. */
    private String verdictOf(Long incidentId) {
        return jdbc.query("""
                SELECT v.verdict FROM incidents i LEFT JOIN verdicts v ON v.incident_id = i.id WHERE i.id = ?""",
                (rs, row) -> Optional.ofNullable(rs.getString("verdict")), incidentId)
                .stream().findFirst()
                .orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "Incident not found"))
                .orElse(null);
    }

    private List<View> answers(Long incidentId) {
        return jdbc.query("""
                SELECT u.username, f.label, f.updated_at FROM incident_feedback f
                JOIN app_users u ON u.id = f.user_id WHERE f.incident_id = ? ORDER BY f.created_at, u.username""",
                (rs, row) -> new View(rs.getString("username"), rs.getString("label"),
                        rs.getTimestamp("updated_at").toInstant()), incidentId);
    }
}
