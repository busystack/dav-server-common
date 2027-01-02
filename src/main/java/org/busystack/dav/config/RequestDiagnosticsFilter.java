package org.busystack.dav.config;

import jakarta.servlet.DispatcherType;
import jakarta.servlet.FilterChain;
import jakarta.servlet.RequestDispatcher;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.web.filter.OncePerRequestFilter;

/** Useful correlation/latency without logging resource paths, identities, headers or bodies. */
final class RequestDiagnosticsFilter extends OncePerRequestFilter {
  private static final String CORRELATION = "org.busystack.caldav.config.RequestDiagnosticsFilter" + ".request";

  private record Request(String id, String surface, String method, long started) {}

  private final OperationalProblems problems;

  RequestDiagnosticsFilter(OperationalProblems problems) {
    this.problems = problems;
  }

  private static final org.slf4j.Logger LOG =
      LoggerFactory.getLogger(RequestDiagnosticsFilter.class);

  @Override
  protected boolean shouldNotFilterErrorDispatch() {
    return false;
  }

  @Override
  protected void doFilterNestedErrorDispatch(
      HttpServletRequest request, HttpServletResponse response, FilterChain chain)
      throws ServletException, IOException {
    doFilterInternal(request, response, chain);
  }

  @Override
  protected void doFilterInternal(
      HttpServletRequest request, HttpServletResponse response, FilterChain chain)
      throws ServletException, IOException {
    var original = (Request) request.getAttribute(CORRELATION);
    if (original == null) {
      original =
          new Request(
              UUID.randomUUID().toString(), surface(request), method(request), System.nanoTime());
      request.setAttribute(CORRELATION, original);
    }
    String previous = MDC.get("request_id");
    response.setHeader("X-Request-ID", original.id());
    MDC.put("request_id", original.id());
    boolean failed = false;
    try {
      chain.doFilter(request, response);
    } catch (IOException | ServletException | RuntimeException ex) {
      failed = true;
      throw ex;
    } finally {
      LOG.info(
          "event=http_request request_id={} surface={} method={} status={} duration_ms={} authentication={}",
          original.id(),
          original.surface(),
          original.method(),
          failed ? "unavailable" : response.getStatus(),
          TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - original.started()),
          org.busystack.dav.security.AuthenticationResult.outcome(request, response.getStatus()));
      // A thrown filter exception has no final HTTP status yet. The container's ERROR
      // dispatch records the actual response; e.g. oversized form-body CSRF uploads become 413.
      if (!failed)
        problems.record(original.id(), original.surface(), original.method(), response.getStatus());
      if (previous == null) MDC.remove("request_id");
      else MDC.put("request_id", previous);
    }
  }

  private static String surface(HttpServletRequest request) {
    // A container authenticator may reject a request before the REQUEST filter
    // chain starts. The ERROR dispatcher itself normally reports GET /error.
    String uri = request.getDispatcherType() == DispatcherType.ERROR
        && request.getAttribute(RequestDispatcher.ERROR_REQUEST_URI) instanceof String path
        ? path : request.getRequestURI();
    String relative = uri.startsWith(request.getContextPath())
        ? uri.substring(request.getContextPath().length()) : uri;
    return relative.startsWith("/dav")
        ? "dav"
        : relative.startsWith("/oauth")
            ? "oauth"
            : relative.startsWith("/actuator") ? "health" : "browser";
  }

  private static String method(HttpServletRequest request) {
    String verb = request.getDispatcherType() == DispatcherType.ERROR
        && request.getAttribute(RequestDispatcher.ERROR_METHOD) instanceof String original
        ? original : request.getMethod();
    return java.util.Set.of(
                "GET",
                "HEAD",
                "POST",
                "PUT",
                "DELETE",
                "OPTIONS",
                "PROPFIND",
                "PROPPATCH",
                "REPORT",
                "MKCALENDAR",
                "MKCOL",
                "LOCK",
                "UNLOCK",
                "SEARCH",
                "PATCH",
                "COPY",
                "MOVE",
                "ACL")
            .contains(verb)
        ? verb
        : "other";
  }
}
