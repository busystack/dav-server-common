package org.busystack.dav.management;

import jakarta.servlet.http.HttpServletRequest;
import org.busystack.dav.security.RecentAuthentication;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.bind.annotation.ModelAttribute;

/** Shared presentation only: authorization remains in the domain services. */
@ControllerAdvice(annotations = Controller.class)
public class AccountPageAdvice implements AccountLayout {
  private final org.busystack.dav.account.AccountService accounts;
  private final org.springframework.jdbc.core.JdbcTemplate jdbc;
  public record Viewer(String username, String displayName, boolean administrator) {}
  private org.busystack.dav.security.session.BrowserSession browserSessions;

  public AccountPageAdvice(org.busystack.dav.account.AccountService accounts,
      org.springframework.jdbc.core.JdbcTemplate jdbc) {
    this.accounts = accounts;
    this.jdbc = jdbc;
  }

  @org.springframework.beans.factory.annotation.Autowired
  void configureBrowserSessions(
      org.busystack.dav.security.session.BrowserSession browserSessions) {
    this.browserSessions = browserSessions;
  }

  @ModelAttribute
  public void layout(Authentication auth, HttpServletRequest request, Model model) {
    String path = request.getServletPath();
    if (path.equals("/dav") || path.startsWith("/dav/") || path.startsWith("/.well-known/")) return;
    model.addAttribute("portalPath", path);
    model.addAttribute(
        "authenticationNext",
        request.getContextPath()
            + path
            + (request.getQueryString() == null ? "" : "?" + request.getQueryString()));
    model.addAttribute("administrationArea", path.equals("/admin") || path.startsWith("/admin/"));
    String origin =
        path.startsWith("/credentials") || path.startsWith("/security/credentials")
            ? request.getParameter("from")
            : null;
    model.addAttribute("section", section(path, origin));
    model.addAttribute("applicationShell", false);
    model.addAttribute("viewer", null);
    model.addAttribute("primaryCurrent", RecentAuthentication.primaryCurrent(auth));
    model.addAttribute("mfaCurrent", RecentAuthentication.mfaCurrent(auth));
    if (auth != null && auth.isAuthenticated() && !(auth instanceof AnonymousAuthenticationToken)) {
      try {
        var viewer = accounts.find(auth.getName());
        if (viewer == null || !viewer.enabled()) return;
        model.addAttribute("viewer", new Viewer(viewer.username(), viewer.displayName(), viewer.administrator()));
        boolean authPage =
            path.equals("/login")
                || path.startsWith("/auth/")
                || path.equals("/security/recovery/use")
                || path.startsWith("/setup")
                || path.equals("/help/setup");
        model.addAttribute(
            "applicationShell",
            !authPage && org.busystack.dav.security.session.BrowserSession.completed(request));
        if (browserSessions != null
            && org.busystack.dav.security.session.BrowserSession.completed(request)) {
          var session = request.getSession(false);
          var overall = browserSessions.overallDeadline(request);
          if (session != null && overall != null) {
            model.addAttribute(
                "idleDeadline",
                java.time.Instant.ofEpochMilli(session.getLastAccessedTime())
                    .plusSeconds(session.getMaxInactiveInterval())
                    .toEpochMilli());
            model.addAttribute("overallDeadline", overall.toEpochMilli());
            model.addAttribute("serverTime", System.currentTimeMillis());
          }
        }
        model.addAttribute("externallyManaged", accounts.isExternallyManaged(viewer.id()));
        model.addAttribute("hasPasskeys", jdbc.queryForObject("""
            SELECT EXISTS (SELECT 1 FROM public.user_credentials c JOIN public.user_entities u
              ON u.id=c.user_entity_user_id WHERE u.account_id=?)
            """, Boolean.class, viewer.id()));
      } catch (org.springframework.security.access.AccessDeniedException
          | org.springframework.dao.DataAccessException unavailable) {
        // Safe error layouts remain renderable after account revocation or a database outage.
      }
    }
  }

  private static String section(String path, String origin) {
    return path.startsWith("/security") ? "security" : "overview";
  }
}
