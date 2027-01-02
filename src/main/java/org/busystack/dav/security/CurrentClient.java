package org.busystack.dav.security;

import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.server.resource.authentication.BearerTokenAuthentication;
import org.springframework.security.oauth2.server.resource.introspection.BadOpaqueTokenException;
import org.springframework.security.oauth2.server.resource.introspection.OpaqueTokenIntrospector;

/** Revalidate the original grant inside the final write transaction after streaming. */
public final class CurrentClient {
  private CurrentClient() {}

  public static boolean current(Authentication auth, UUID owner, JdbcTemplate db,
      OpaqueTokenIntrospector introspector) {
    if (auth == null || !auth.isAuthenticated() || !owner.toString().equals(auth.getName()) ||
        auth.getAuthorities().stream().noneMatch(a -> "DAV".equals(a.getAuthority()))) return false;
    if (auth instanceof BearerTokenAuthentication bearer) {
      try {
        return owner.toString().equals(introspector.introspect(bearer.getToken().getTokenValue()).getName());
      } catch (BadOpaqueTokenException expired) {
        return false;
      }
    }
    return auth.getDetails() instanceof UUID id && !db.queryForList("""
        WITH credential AS MATERIALIZED (
          SELECT id, expires_at FROM public.dav_credentials
          WHERE account_id=? AND id=? AND revoked_at IS NULL FOR SHARE
        )
        SELECT id FROM credential WHERE expires_at>clock_timestamp()
        """, UUID.class, owner, id).isEmpty();
  }
}
