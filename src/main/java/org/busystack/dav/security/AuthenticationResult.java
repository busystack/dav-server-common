package org.busystack.dav.security;

import jakarta.servlet.http.HttpServletRequest;
import java.util.Locale;

/** Request-local outcomes. Never retain the client-supplied header or an identity. */
public enum AuthenticationResult {
  NONE, BASIC_ACCEPTED, DIGEST_ACCEPTED, BEARER_ACCEPTED,
  BASIC_REJECTED, DIGEST_REJECTED, BEARER_REJECTED,
  PROVIDER_ACCEPTED, PROVIDER_REJECTED;

  public void record(HttpServletRequest request) {
    request.setAttribute(AuthenticationResult.class.getName(), this);
  }

  public static AuthenticationResult outcome(HttpServletRequest request, int status) {
    var event = request.getAttribute(AuthenticationResult.class.getName());
    if (event instanceof AuthenticationResult result) return result;
    return status == 401 ? credential(request, false) : NONE;
  }

  static AuthenticationResult credential(HttpServletRequest request, boolean accepted) {
    String header = request.getHeader("Authorization");
    int end = header == null ? -1 : header.indexOf(' ');
    if (end <= 0 || end > 6) return NONE;
    return switch (header.substring(0, end).toLowerCase(Locale.ROOT)) {
      case "basic" -> accepted ? BASIC_ACCEPTED : BASIC_REJECTED;
      case "digest" -> accepted ? DIGEST_ACCEPTED : DIGEST_REJECTED;
      case "bearer" -> accepted ? BEARER_ACCEPTED : BEARER_REJECTED;
      default -> NONE;
    };
  }
}
