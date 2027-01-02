package org.busystack.dav.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.web.filter.OncePerRequestFilter;

/** Browser controls bind scalar parameters. OAuth protocol endpoints have a separate chain. */
final class BrowserParameters extends OncePerRequestFilter {
  @Override
  protected void doFilterInternal(
      HttpServletRequest request, HttpServletResponse response, FilterChain chain)
      throws ServletException, IOException {
    // Multipart admission and its size errors belong to the upload controller.
    String type = request.getContentType();
    if ((type == null || !type.regionMatches(true, 0, "multipart/", 0, 10))
        && request.getParameterMap().values().stream().anyMatch(values -> values.length != 1)) {
      response.sendError(HttpServletResponse.SC_BAD_REQUEST);
      return;
    }
    chain.doFilter(request, response);
  }
}
