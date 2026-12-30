package org.busystack.dav.security;

import java.util.Set;

/** Supplied by the application. A discovery URL may only redirect to a configured location. */
public record DavProfile(Set<String> methods, Set<String> discovery, Set<String> apiRoots) {
  public DavProfile(Set<String> methods, Set<String> discovery) {
    this(methods, discovery, Set.of());
  }

  public DavProfile {
    methods = Set.copyOf(methods);
    apiRoots = Set.copyOf(apiRoots);
    if (apiRoots.stream().anyMatch(root -> !root.matches("/api/v[1-9][0-9]*")))
      throw new IllegalArgumentException("Client API roots must be explicitly versioned");
    discovery = Set.copyOf(discovery);
    if (discovery.stream().anyMatch(path -> !path.matches("/\\.well-known/[a-z0-9-]+")))
      throw new IllegalArgumentException("Discovery requires exact well-known paths");
  }
  String[] clientPatterns() {
    return java.util.stream.Stream.concat(java.util.stream.Stream.of("/dav"),
        apiRoots.stream()).map(root -> root + "/**").toArray(String[]::new);
  }

  boolean isClientPath(String path) {
    return path.equals("/dav") || path.startsWith("/dav/") ||
        apiRoots.stream().anyMatch(root -> path.equals(root) || path.startsWith(root + "/"));
  }
}
