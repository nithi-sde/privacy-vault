package dev.nithish.privacyvault.common;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.servlet.mvc.method.annotation.ResponseEntityExceptionHandler;

/**
 * Turns every error into an RFC 7807 ProblemDetail. Framework errors (validation, bad JSON, 404, 405...)
 * are handled by the parent class; anything unexpected becomes a generic 500.
 *
 * Security rule 6: the client gets a generic message plus the request id; the stack trace goes only to
 * the server log, where the request id lets you find it.
 */
@RestControllerAdvice
public class GlobalExceptionHandler extends ResponseEntityExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(GlobalExceptionHandler.class);

    /** @PreAuthorize denials surface here (not in the filter chain). Must be 403, never a 500. */
    @ExceptionHandler(org.springframework.security.access.AccessDeniedException.class)
    ResponseEntity<Object> handleDenied(org.springframework.security.access.AccessDeniedException ex) {
        return problem(HttpStatus.FORBIDDEN, "Forbidden", "You do not have access to this resource.");
    }

    @ExceptionHandler(org.springframework.security.core.AuthenticationException.class)
    ResponseEntity<Object> handleUnauthenticated(org.springframework.security.core.AuthenticationException ex) {
        return problem(HttpStatus.UNAUTHORIZED, "Unauthorized", "Authentication is required.");
    }

    private ResponseEntity<Object> problem(HttpStatus status, String title, String detail) {
        ProblemDetail pd = ProblemDetail.forStatusAndDetail(status, detail);
        pd.setTitle(title);
        addRequestId(pd);
        return ResponseEntity.status(status).body(pd);
    }

    /** Same generic 401 for every refresh failure; the dead cookies are cleared so the browser stops sending them. */
    @ExceptionHandler(dev.nithish.privacyvault.auth.InvalidRefreshTokenException.class)
    ResponseEntity<Object> handleInvalidRefresh(dev.nithish.privacyvault.auth.InvalidRefreshTokenException ex) {
        ProblemDetail pd = ProblemDetail.forStatusAndDetail(HttpStatus.UNAUTHORIZED,
                "Authentication is required.");
        pd.setTitle("Unauthorized");
        addRequestId(pd);
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                .header(org.springframework.http.HttpHeaders.SET_COOKIE,
                        dev.nithish.privacyvault.auth.RefreshCookies.clearRefresh().toString())
                .header(org.springframework.http.HttpHeaders.SET_COOKIE,
                        dev.nithish.privacyvault.auth.RefreshCookies.clearCsrf().toString())
                .header(org.springframework.http.HttpHeaders.CACHE_CONTROL, "no-store")
                .body(pd);
    }

    /** FR-3.3: per-endpoint limits (refresh per session, DSAR per user). */
    @ExceptionHandler(dev.nithish.privacyvault.ratelimit.RateLimitExceededException.class)
    ResponseEntity<Object> handleRateLimited(dev.nithish.privacyvault.ratelimit.RateLimitExceededException ex) {
        log.warn("security_event=rate_limited scope=endpoint ip_trunc={}", ClientIp.currentTruncated());
        ProblemDetail pd = ProblemDetail.forStatusAndDetail(HttpStatus.TOO_MANY_REQUESTS,
                "Too many requests. Retry after " + ex.retryAfterSeconds() + " seconds.");
        pd.setTitle("Too Many Requests");
        addRequestId(pd);
        return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                .header(org.springframework.http.HttpHeaders.RETRY_AFTER, Long.toString(ex.retryAfterSeconds()))
                .body(pd);
    }

    @ExceptionHandler(dev.nithish.privacyvault.dsar.StepUpRequiredException.class)
    ResponseEntity<Object> handleStepUp(dev.nithish.privacyvault.dsar.StepUpRequiredException ex) {
        ProblemDetail pd = ProblemDetail.forStatusAndDetail(HttpStatus.FORBIDDEN, ex.getMessage());
        pd.setTitle("Step-up authentication required");
        pd.setType(java.net.URI.create(dev.nithish.privacyvault.dsar.StepUpRequiredException.PROBLEM_TYPE));
        addRequestId(pd);
        return ResponseEntity.status(HttpStatus.FORBIDDEN).body(pd);
    }

    @ExceptionHandler(dev.nithish.privacyvault.dsar.ExportGoneException.class)
    ResponseEntity<Object> handleExportGone(dev.nithish.privacyvault.dsar.ExportGoneException ex) {
        return problem(HttpStatus.GONE, "Gone", ex.getMessage());
    }

    @ExceptionHandler(dev.nithish.privacyvault.dsar.DsarNotFoundException.class)
    ResponseEntity<Object> handleDsarNotFound(dev.nithish.privacyvault.dsar.DsarNotFoundException ex) {
        return problem(HttpStatus.NOT_FOUND, "Not Found", ex.getMessage());
    }

    @ExceptionHandler({dev.nithish.privacyvault.dsar.IllegalDsarTransitionException.class,
            dev.nithish.privacyvault.dsar.DuplicateDsarException.class,
            org.springframework.orm.ObjectOptimisticLockingFailureException.class})
    ResponseEntity<Object> handleConflict(RuntimeException ex) {
        String detail = ex instanceof org.springframework.orm.ObjectOptimisticLockingFailureException
                ? "The request was changed concurrently. Reload and try again." : ex.getMessage();
        return problem(HttpStatus.CONFLICT, "Conflict", detail);
    }

    @ExceptionHandler(dev.nithish.privacyvault.consent.UnknownPurposeException.class)
    ResponseEntity<Object> handleUnknownPurpose(dev.nithish.privacyvault.consent.UnknownPurposeException ex) {
        return problem(HttpStatus.NOT_FOUND, "Not Found", "Unknown consent purpose.");
    }

    /** Invalid path/query parameters (@Validated controllers): 400, with field names but no rejected values. */
    @ExceptionHandler(jakarta.validation.ConstraintViolationException.class)
    ResponseEntity<Object> handleConstraintViolation(jakarta.validation.ConstraintViolationException ex) {
        return problem(HttpStatus.BAD_REQUEST, "Bad Request", "Invalid request parameters.");
    }

    @ExceptionHandler(Exception.class)
    ResponseEntity<Object> handleUnexpected(Exception ex) {
        log.error("Unhandled exception", ex);
        ProblemDetail pd = ProblemDetail.forStatusAndDetail(HttpStatus.INTERNAL_SERVER_ERROR,
                "An unexpected error occurred.");
        pd.setTitle("Internal Server Error");
        addRequestId(pd);
        return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(pd);
    }

    @Override
    protected ResponseEntity<Object> handleExceptionInternal(Exception ex, Object body,
            org.springframework.http.HttpHeaders headers, org.springframework.http.HttpStatusCode statusCode,
            org.springframework.web.context.request.WebRequest request) {
        ResponseEntity<Object> response = super.handleExceptionInternal(ex, body, headers, statusCode, request);
        if (response != null && response.getBody() instanceof ProblemDetail pd) {
            addRequestId(pd);
        }
        return response;
    }

    private static void addRequestId(ProblemDetail pd) {
        String id = MDC.get(RequestIdFilter.MDC_KEY);
        if (id != null) {
            pd.setProperty("requestId", id);
        }
    }
}
