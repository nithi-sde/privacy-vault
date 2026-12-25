package dev.nithish.privacyvault.dsar;

/** FR-6.3: 403 with a machine-readable problem type so the SPA knows to send the user through re-login. */
public class StepUpRequiredException extends RuntimeException {
    public static final String PROBLEM_TYPE = "https://privacyvault.dev/problems/step-up-required";

    public StepUpRequiredException() {
        super("Please confirm your identity by signing in with GitHub again.");
    }
}
