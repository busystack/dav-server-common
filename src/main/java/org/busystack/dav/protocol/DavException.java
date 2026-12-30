package org.busystack.dav.protocol;

import javax.xml.namespace.QName;

/** An intentional protocol failure; messages never contain submitted resource data. */
public final class DavException extends RuntimeException {
  private final int status;
  private final QName condition;
  private final String failingHref;
  private final QName requiredPrivilege;

  public DavException(int status, QName condition) {
    this(status, condition, null, null);
  }

  public DavException(int status, QName condition, String failingHref, QName requiredPrivilege) {
    super("DAV request rejected (" + status + ")");
    if (requiredPrivilege != null && failingHref == null)
      throw new IllegalArgumentException("Privilege failures require a resource and privilege");
    if (failingHref != null && (condition == null || failingHref.isBlank()))
      throw new IllegalArgumentException("DAV resource conditions require a name and href");
    this.status = status;
    this.condition = condition;
    this.failingHref = failingHref;
    this.requiredPrivilege = requiredPrivilege;
  }

  public int status() {
    return status;
  }

  public QName condition() {
    return condition;
  }

  public String failingHref() {
    return failingHref;
  }

  public QName requiredPrivilege() {
    return requiredPrivilege;
  }
}
