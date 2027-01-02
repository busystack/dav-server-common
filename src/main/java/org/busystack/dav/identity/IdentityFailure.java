package org.busystack.dav.identity;

public final class IdentityFailure extends RuntimeException {
  public enum Kind { NOT_FOUND, PRECONDITION }
  private final Kind kind;

  public IdentityFailure(Kind kind) {
    super(kind.name());
    this.kind = kind;
  }

  public Kind kind() { return kind; }
}
