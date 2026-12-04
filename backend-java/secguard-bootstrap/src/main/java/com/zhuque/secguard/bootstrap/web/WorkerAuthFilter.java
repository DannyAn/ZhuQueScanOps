package com.zhuque.secguard.bootstrap.web;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

/**
 * Protects internal Go Worker callback endpoints (/claim, /heartbeat, /complete) when
 * SECGUARD_WORKER_TOKEN is configured in production.
 */
@Component
@Order(5)
public class WorkerAuthFilter extends OncePerRequestFilter {

    private final String configuredWorkerToken;

    public WorkerAuthFilter(@Value("${secguard.worker.shared-token:}") String configuredWorkerToken) {
        this.configuredWorkerToken = configuredWorkerToken == null ? "" : configuredWorkerToken.trim();
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain
    ) throws ServletException, IOException {
        if (!configuredWorkerToken.isEmpty() && isWorkerEndpoint(request.getRequestURI())) {
            String supplied = request.getHeader("X-Worker-Token");
            if (supplied == null || !MessageDigest.isEqual(
                    configuredWorkerToken.getBytes(StandardCharsets.UTF_8),
                    supplied.trim().getBytes(StandardCharsets.UTF_8))) {
                response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
                response.setContentType("application/json;charset=UTF-8");
                response.getWriter().write("{\"error\":\"Invalid or missing X-Worker-Token\"}");
                return;
            }
        }
        filterChain.doFilter(request, response);
    }

    private boolean isWorkerEndpoint(String uri) {
        return "/api/scan-tasks/claim".equals(uri)
                || (uri != null && uri.startsWith("/api/scan-tasks/")
                && (uri.endsWith("/heartbeat") || uri.endsWith("/complete")));
    }
}
