package com.securityanalyst.gateway.feedback;

import static com.securityanalyst.gateway.NoEcho.doesNotEcho;
import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.Comparator;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

import com.securityanalyst.gateway.PostgresIntegrationTest;
import com.securityanalyst.gateway.auth.AuthCookies;
import com.securityanalyst.gateway.auth.Role;
import com.securityanalyst.gateway.auth.User;
import com.securityanalyst.gateway.auth.UserRepository;
import com.securityanalyst.gateway.identity.Baseline;
import com.securityanalyst.gateway.identity.DemoIdentities;
import com.securityanalyst.gateway.identity.MonitoredIdentityService;

import jakarta.servlet.http.Cookie;

/**
 * Analyst feedback (step 25a, ADR-66): who may answer, when, what is stored and audited, and how
 * the answers add up. Not @Transactional: answers are committed as in real use. Cleans up its own
 * users and incidents (their answers go with them); its audit entries stay, as everyone's do.
 */
@SpringBootTest
@AutoConfigureMockMvc
class FeedbackTest extends PostgresIntegrationTest {

    private static final String PASSWORD = "correct horse battery staple";
    /** Someone who is not one of the fictional employees, so incidents about them can be real. */
    private static final String PERSON = "feedback.person";

    @Autowired
    private MockMvc mvc;
    @Autowired
    private JdbcTemplate jdbc;
    @Autowired
    private UserRepository users;
    @Autowired
    private PasswordEncoder passwordEncoder;
    @Autowired
    private FeedbackService feedback;
    @Autowired
    private MonitoredIdentityService identities;

    private Cookie analyst;
    private Cookie second;
    private Long creator;

    private Cookie login(String username, Role role) throws Exception {
        users.save(new User(username, passwordEncoder.encode(PASSWORD), role));
        return mvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
                .content("{\"username\":\"" + username + "\",\"password\":\"" + PASSWORD + "\"}"))
                .andReturn().getResponse().getCookie(AuthCookies.ACCESS_TOKEN);
    }

    @BeforeEach
    void twoAnalysts() throws Exception {
        clean();
        analyst = login("feedback.analyst", Role.ANALYST);
        second = login("feedback.second", Role.ANALYST);
        creator = users.findByUsername("feedback.analyst").orElseThrow().getId();
        identities.create(PERSON, "Feedback Person", new Baseline(List.of("IN"), 3, 15, List.of("Windows NT 10.0"),
                List.of("hr@example.com"), List.of("+15555550100"), "Delhi"));
    }

    @AfterEach
    void clean() {
        jdbc.update("DELETE FROM incidents WHERE created_by IN (SELECT id FROM app_users WHERE username LIKE 'feedback.%')");
        jdbc.update("DELETE FROM app_users WHERE username LIKE 'feedback.%'");
        jdbc.update("DELETE FROM monitored_identities WHERE identity = ?", PERSON);
    }

    /** An investigated incident: its source, its status after the verdict, and the verdict (null: none yet). */
    private Long incident(String source, String status, String verdict) {
        return incident(source, status, verdict, PERSON);
    }

    private Long incident(String source, String status, String verdict, String subject) {
        Long id = jdbc.queryForObject("""
                INSERT INTO incidents (kind, subject_identity, payload, status, source, created_by)
                VALUES ('email', ?, '{}'::jsonb, ?, ?, ?) RETURNING id""", Long.class, subject, status, source, creator);
        if (verdict != null) {
            jdbc.update("""
                    INSERT INTO verdicts (incident_id, verdict, attack_type, risk_score, agent_verdict, agent_risk_score,
                        disagreement, engine, cited_evidence, counterfactual)
                    VALUES (?, ?, 'other', 50, ?, 50, false, 'rules', '[]'::jsonb, 'none')""", id, verdict, verdict);
        }
        return id;
    }

    private ResultActions answer(Long id, String label, Cookie who) throws Exception {
        return mvc.perform(post("/api/incidents/" + id + "/feedback").cookie(who).contentType(MediaType.APPLICATION_JSON)
                .content("{\"label\":\"" + label + "\"}"));
    }

    private List<Map<String, Object>> stored(Long id) {
        return jdbc.queryForList("""
                SELECT u.username, f.label FROM incident_feedback f JOIN app_users u ON u.id = f.user_id
                WHERE f.incident_id = ? ORDER BY u.username""", id);
    }

    private List<Map<String, Object>> auditEntries(Long id) {
        return jdbc.queryForList("SELECT actor, event, data::text AS data FROM audit_log WHERE incident_id = ? ORDER BY seq", id);
    }

    @Test
    void anAnalystRecordsWhatTheIncidentReallyWas() throws Exception {
        Long id = incident("api", "needs_review", "malicious");

        answer(id, "harmless", analyst).andExpect(status().isOk())
                .andExpect(jsonPath("$[0].username").value("feedback.analyst"))
                .andExpect(jsonPath("$[0].label").value("harmless"))
                .andExpect(jsonPath("$[0].updatedAt").exists());

        assertThat(stored(id)).containsExactly(Map.of("username", "feedback.analyst", "label", "harmless"));
    }

    @Test
    void theAuditEntryHoldsOnlyWhoWhatAndTheVerdict() throws Exception {
        Long id = incident("api", "needs_review", "malicious");

        answer(id, "harmless", analyst).andExpect(status().isOk());

        assertThat(auditEntries(id)).containsExactly(Map.of("actor", "feedback.analyst", "event", "feedback.recorded",
                "data", "{\"label\": \"harmless\", \"verdict\": \"malicious\"}"));
    }

    @Test
    void changingYourMindReplacesTheAnswerAndTheAuditLogKeepsBoth() throws Exception {
        Long id = incident("api", "needs_review", "suspicious");

        answer(id, "attack", analyst).andExpect(status().isOk());
        answer(id, "attack", analyst).andExpect(status().isOk());   // the same again: nothing new
        answer(id, "harmless", analyst).andExpect(status().isOk());

        assertThat(stored(id)).containsExactly(Map.of("username", "feedback.analyst", "label", "harmless"));
        assertThat(auditEntries(id)).extracting(e -> e.get("data")).containsExactly(
                "{\"label\": \"attack\", \"verdict\": \"suspicious\"}", "{\"label\": \"harmless\", \"verdict\": \"suspicious\"}");
    }

    @Test
    void eachAnalystHasTheirOwnAnswer() throws Exception {
        Long id = incident("api", "closed", "benign");

        answer(id, "attack", analyst).andExpect(status().isOk());
        answer(id, "harmless", second).andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(2));

        mvc.perform(get("/api/incidents/" + id + "/feedback").cookie(analyst)).andExpect(status().isOk())
                .andExpect(jsonPath("$[0].username").value("feedback.analyst"))
                .andExpect(jsonPath("$[0].label").value("attack"))
                .andExpect(jsonPath("$[1].username").value("feedback.second"))
                .andExpect(jsonPath("$[1].label").value("harmless"));
    }

    @Test
    void viewersMayReadButNotAnswer() throws Exception {
        Long id = incident("api", "needs_review", "malicious");
        Cookie viewer = login("feedback.viewer", Role.VIEWER);

        answer(id, "attack", viewer).andExpect(status().isForbidden());
        mvc.perform(get("/api/incidents/" + id + "/feedback").cookie(viewer)).andExpect(status().isOk());
        mvc.perform(get("/api/feedback/summary").cookie(viewer)).andExpect(status().isOk());

        assertThat(stored(id)).isEmpty();
    }

    @Test
    void adminsMayAnswer() throws Exception {
        Long id = incident("api", "needs_review", "malicious");

        answer(id, "attack", login("feedback.admin", Role.ADMIN)).andExpect(status().isOk());
    }

    @Test
    void nothingWithoutALogin() throws Exception {
        Long id = incident("api", "needs_review", "malicious");

        mvc.perform(post("/api/incidents/" + id + "/feedback").contentType(MediaType.APPLICATION_JSON)
                .content("{\"label\":\"attack\"}")).andExpect(status().isUnauthorized());
        mvc.perform(get("/api/incidents/" + id + "/feedback")).andExpect(status().isUnauthorized());
        mvc.perform(get("/api/feedback/summary")).andExpect(status().isUnauthorized());
        assertThat(stored(id)).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = { "malicious", "ATTACK", "attack!", "Harmless", "<b>harmless</b>" })
    void anyOtherAnswerIsRefusedWithoutRepeatingIt(String label) throws Exception {
        Long id = incident("api", "needs_review", "malicious");

        answer(id, label, analyst).andExpect(status().isBadRequest()).andExpect(doesNotEcho(label));

        assertThat(stored(id)).isEmpty();
    }

    @Test
    void aMissingOrEmptyAnswerIsRefused() throws Exception {
        Long id = incident("api", "needs_review", "malicious");

        mvc.perform(post("/api/incidents/" + id + "/feedback").cookie(analyst).contentType(MediaType.APPLICATION_JSON)
                .content("{}")).andExpect(status().isBadRequest());
        answer(id, "", analyst).andExpect(status().isBadRequest());
        assertThat(stored(id)).isEmpty();
    }

    @Test
    void anIncidentStillBeingInvestigatedCannotBeJudgedYet() throws Exception {
        Long id = incident("api", "investigating", null);

        answer(id, "attack", analyst).andExpect(status().isConflict())
                .andExpect(jsonPath("$.error").value("This incident has no verdict yet"));

        assertThat(stored(id)).isEmpty();
        assertThat(auditEntries(id)).isEmpty();
    }

    @Test
    void anUnknownIncidentIsNotFound() throws Exception {
        Long gone = incident("api", "closed", "benign");
        jdbc.update("DELETE FROM incidents WHERE id = ?", gone);

        answer(gone, "attack", analyst).andExpect(status().isNotFound());
        mvc.perform(get("/api/incidents/" + gone + "/feedback").cookie(analyst)).andExpect(status().isNotFound());
    }

    @Test
    void theSummaryFillsTheFourBoxesAndKeepsMadeUpIncidentsApart() throws Exception {
        FeedbackService.Summary before = feedback.summary();

        answer(incident("api", "needs_review", "malicious"), "attack", analyst);          // caught
        answer(incident("api", "awaiting_approval", "malicious"), "attack", analyst);     // caught (sent to a person)
        answer(incident("api", "closed", "benign"), "attack", analyst);                   // missed
        answer(incident("api", "needs_review", "suspicious"), "harmless", analyst);       // false alarm
        answer(incident("api", "closed", "benign"), "harmless", analyst);                 // correctly closed
        answer(incident("demo", "needs_review", "malicious"), "attack", analyst);         // made up: apart
        answer(incident("red_team", "closed", "benign"), "harmless", analyst);            // made up: apart
        incident("api", "needs_review", "malicious");                                     // no answer: not counted

        FeedbackService.Summary after = feedback.summary();
        assertThat(difference(before.real(), after.real())).isEqualTo(new FeedbackService.Counts(2, 1, 1, 1, 0, 0));
        assertThat(difference(before.demo(), after.demo())).isEqualTo(new FeedbackService.Counts(1, 0, 0, 1, 0, 0));
    }

    @Test
    void anIncidentAboutAFictionalEmployeeIsNeverReal() throws Exception {
        assertThat(DemoIdentities.IDENTITIES).containsExactly("priya.sharma", "arjun.mehta", "sara.khan");
        FeedbackService.Summary before = feedback.summary();

        for (String employee : DemoIdentities.IDENTITIES) {
            answer(incident("api", "needs_review", "malicious", employee), "attack", analyst);
        }

        FeedbackService.Summary after = feedback.summary();
        assertThat(difference(before.real(), after.real())).isEqualTo(new FeedbackService.Counts(0, 0, 0, 0, 0, 0));
        assertThat(difference(before.demo(), after.demo())).isEqualTo(new FeedbackService.Counts(3, 0, 0, 0, 0, 0));
    }

    @Test
    void whenAnalystsDisagreeTheLatestAnswerCountsAndTheIncidentIsMarkedDisputed() throws Exception {
        Long id = incident("api", "closed", "benign");
        FeedbackService.Summary before = feedback.summary();

        answer(id, "harmless", analyst).andExpect(status().isOk());
        answer(id, "attack", second).andExpect(status().isOk());

        // One incident, counted once: missed (the latest answer says attack), and disputed.
        assertThat(difference(before.real(), feedback.summary().real())).isEqualTo(new FeedbackService.Counts(0, 1, 0, 0, 1, -1));
    }

    @Test
    void theSummaryIsServedAsJson() throws Exception {
        mvc.perform(get("/api/feedback/summary").cookie(analyst)).andExpect(status().isOk())
                .andExpect(jsonPath("$.real.caught").isNumber())
                .andExpect(jsonPath("$.real.correctlyClosed").isNumber())
                .andExpect(jsonPath("$.demo.disputed").isNumber())
                .andExpect(jsonPath("$.demo.unjudged").isNumber());
    }

    @Test
    void theSummaryCountsClosedIncidentsNobodyHasJudgedInTheirOwnGroup() throws Exception {
        FeedbackService.Summary before = feedback.summary();

        incident("api", "closed", "benign");                                              // unjudged, real
        incident("demo", "closed", "benign");                                             // unjudged, made up
        incident("api", "closed", "benign", "sara.khan");                                 // unjudged, made up
        incident("api", "closed", null);                                                  // no verdict: cannot be judged
        incident("api", "needs_review", "malicious");                                     // sent to a person
        answer(incident("api", "closed", "benign"), "harmless", analyst);                 // judged

        FeedbackService.Summary after = feedback.summary();
        assertThat(difference(before.real(), after.real())).isEqualTo(new FeedbackService.Counts(0, 0, 0, 1, 0, 1));
        assertThat(difference(before.demo(), after.demo())).isEqualTo(new FeedbackService.Counts(0, 0, 0, 0, 0, 2));
    }

    /** What the review should offer, worked out apart from its query: other tests' incidents count too. */
    private List<Long> expectedReview() {
        return jdbc.queryForList("""
                SELECT i.id, i.status, md5(i.id::text) AS hash, v.incident_id IS NOT NULL AS has_verdict,
                       (SELECT count(*) FROM incident_feedback f WHERE f.incident_id = i.id) AS answers
                FROM incidents i LEFT JOIN verdicts v ON v.incident_id = i.id""").stream()
                .filter(row -> row.get("status").equals("closed") && row.get("has_verdict").equals(true)
                        && row.get("answers").equals(0L))
                .sorted(Comparator.comparing(row -> (String) row.get("hash")))
                .limit(3).map(row -> (Long) row.get("id")).toList();
    }

    private List<Long> offered() {
        return feedback.review().stream().map(FeedbackService.ToReview::id).toList();
    }

    @Test
    void theReviewOffersThreeClosedIncidentsNobodyHasJudgedInAFixedShuffledOrder() throws Exception {
        for (int i = 0; i < 25; i++) {
            incident(i % 2 == 0 ? "api" : "demo", "closed", "benign");
            incident("api", "needs_review", "malicious");
            incident("api", "closed", null);
            Long judged = incident("api", "closed", "benign");
            jdbc.update("INSERT INTO incident_feedback (incident_id, user_id, label) VALUES (?, ?, 'harmless')", judged, creator);
        }

        assertThat(offered()).hasSize(3).isEqualTo(expectedReview());
        assertThat(offered()).isEqualTo(offered());
    }

    @Test
    void anAnsweredIncidentLeavesTheReviewForEveryoneAndAnotherTakesItsPlace() throws Exception {
        for (int i = 0; i < 4; i++) {
            incident("api", "closed", "benign");
        }
        List<Long> first = offered();

        answer(first.get(0), "attack", analyst).andExpect(status().isOk());

        List<Long> next = offered();
        assertThat(next).hasSize(3).doesNotContain(first.get(0)).startsWith(first.get(1), first.get(2));
        mvc.perform(get("/api/feedback/review").cookie(second)).andExpect(status().isOk())
                .andExpect(jsonPath("$[0].id").value(first.get(1)));
        // This answer may be on another class's incident; it goes with the analyst who gave it.
    }

    @Test
    void theReviewSaysOnlyWhatACardShows() throws Exception {
        incident("demo", "closed", "benign");

        mvc.perform(get("/api/feedback/review").cookie(analyst)).andExpect(status().isOk())
                .andExpect(jsonPath("$[0].keys()").value(containsInAnyOrder("id", "kind", "subjectName", "source", "createdAt")));
    }

    @Test
    void onlyPeopleWhoMayAnswerAreOfferedIncidentsToReview() throws Exception {
        mvc.perform(get("/api/feedback/review")).andExpect(status().isUnauthorized());
        mvc.perform(get("/api/feedback/review").cookie(login("feedback.viewer", Role.VIEWER)))
                .andExpect(status().isForbidden());
        mvc.perform(get("/api/feedback/review").cookie(login("feedback.admin", Role.ADMIN))).andExpect(status().isOk());
    }

    private static FeedbackService.Counts difference(FeedbackService.Counts a, FeedbackService.Counts b) {
        return new FeedbackService.Counts(b.caught() - a.caught(), b.missed() - a.missed(), b.falseAlarms() - a.falseAlarms(),
                b.correctlyClosed() - a.correctlyClosed(), b.disputed() - a.disputed(), b.unjudged() - a.unjudged());
    }
}
