package org.busystack.dav.security;

import java.util.Set;

/** Supplied by the application. A discovery URL may only redirect to a configured location. */
public record DavProfile(Set<String> methods, Set<String> discovery) {
  public DavProfile {
    methods = Set.copyOf(methods);
    discovery = Set.copyOf(discovery);
    if (discovery.stream().anyMatch(path -> !path.matches("/\\.well-known/[a-z0-9-]+")))
      throw new IllegalArgumentException("Discovery requires exact well-known paths");
  }
}
