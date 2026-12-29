package com.complaintticketing.web;

import jakarta.persistence.OptimisticLockException;
import java.util.List;
import org.springframework.dao.DataAccessException;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.validation.FieldError;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.context.request.WebRequest;
import org.springframework.web.servlet.mvc.method.annotation.ResponseEntityExceptionHandler;

@RestControllerAdvice
class ApiExceptionHandler extends ResponseEntityExceptionHandler {

    @ExceptionHandler({OptimisticLockingFailureException.class, OptimisticLockException.class})
    ResponseEntity<ProblemDetail> conflict() {
        return failure(HttpStatus.CONFLICT, "The resource changed. Reload it and retry.");
    }

    @ExceptionHandler(AuthenticationException.class)
    ResponseEntity<ProblemDetail> unauthorized() {
        return failure(HttpStatus.UNAUTHORIZED, "Authentication failed.");
    }

    @ExceptionHandler(AccessDeniedException.class)
    ResponseEntity<ProblemDetail> forbidden() {
        return failure(HttpStatus.FORBIDDEN, "Access is denied.");
    }

    @ExceptionHandler(DataAccessException.class)
    ResponseEntity<ProblemDetail> persistenceUnavailable(DataAccessException ex) {
        logger.error("Persistence operation failed: " + ex.getClass().getSimpleName());
        return failure(HttpStatus.SERVICE_UNAVAILABLE, "A required service is temporarily unavailable.");
    }

    @Override
    protected ResponseEntity<Object> handleMethodArgumentNotValid(MethodArgumentNotValidException ex,
            HttpHeaders headers, HttpStatusCode status, WebRequest request) {
        ProblemDetail problem = ApiProblems.detail(HttpStatus.BAD_REQUEST, "One or more fields are invalid.");
        List<Violation> errors = ex.getBindingResult().getFieldErrors().stream()
                .map(error -> new Violation(error.getField(), validationCode(error)))
                .distinct().toList();
        problem.setProperty("errors", errors);
        return super.handleExceptionInternal(ex, problem, headers, status, request);
    }

    @Override
    protected ResponseEntity<Object> handleExceptionInternal(Exception ex, Object body, HttpHeaders headers,
            HttpStatusCode code, WebRequest request) {
        HttpStatus status = HttpStatus.valueOf(code.value());
        return super.handleExceptionInternal(ex, ApiProblems.detail(status, mvcDescription(status)),
                headers, code, request);
    }

    private static String mvcDescription(HttpStatus status) {
        return switch (status) {
            case BAD_REQUEST -> "The request could not be read or contains invalid input.";
            case NOT_FOUND -> "The requested resource does not exist.";
            case CONTENT_TOO_LARGE -> "The request exceeds the upload size limit.";
            default -> status.getReasonPhrase();
        };
    }

    private static String validationCode(FieldError error) {
        return error.getCode() == null ? "Invalid" : error.getCode();
    }

    private static ResponseEntity<ProblemDetail> failure(HttpStatus status, String description) {
        return ResponseEntity.status(status).header(HttpHeaders.CACHE_CONTROL, "no-store")
                .body(ApiProblems.detail(status, description));
    }

    private record Violation(String field, String code) {}
}
