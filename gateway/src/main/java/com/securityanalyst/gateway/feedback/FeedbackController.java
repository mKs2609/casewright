package com.securityanalyst.gateway.feedback;

import java.util.List;

import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import com.securityanalyst.gateway.auth.AuthenticatedUser;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;

/**
 * Analysts' answers about what incidents really were (ADR-66). Reading needs a login; answering
 * needs an analyst or an admin, which SecurityConfig checks.
 */
@RestController
public class FeedbackController {

    private final FeedbackService feedback;

    public FeedbackController(FeedbackService feedback) {
        this.feedback = feedback;
    }

    /** Only two answers exist. Anything else is refused, and never repeated back. */
    public record FeedbackRequest(
            @NotNull(message = "is required")
            @Pattern(regexp = "^(attack|harmless)$", message = "must be attack or harmless")
            String label) {
    }

    @PostMapping("/api/incidents/{id}/feedback")
    public List<FeedbackService.View> record(@PathVariable Long id, @Valid @RequestBody FeedbackRequest request,
            @AuthenticationPrincipal AuthenticatedUser user) {
        return feedback.record(id, request.label(), user);
    }

    @GetMapping("/api/incidents/{id}/feedback")
    public List<FeedbackService.View> forIncident(@PathVariable Long id) {
        return feedback.forIncident(id);
    }

    @GetMapping("/api/feedback/summary")
    public FeedbackService.Summary summary() {
        return feedback.summary();
    }

    @GetMapping("/api/feedback/review")
    public List<FeedbackService.ToReview> review() {
        return feedback.review();
    }
}
