package org.busystack.dav.protocol;

import static org.busystack.dav.protocol.DavXml.*;

import java.util.*;
import java.util.function.Function;
import javax.xml.namespace.QName;
import org.w3c.dom.Element;

/** RFC 3744 XML mechanisms for servers using named principals and positive grants.
 * The resource policy validates privilege combinations, applies grants and computes access. */
public final class DavAcl {
  public static final Set<QName> PROPERTIES = Set.of(d("group"),d("supported-privilege-set"),
      d("current-user-privilege-set"),d("acl"),d("acl-restrictions"),d("inherited-acl-set"));
  public record Ace(String href, Set<QName> privileges, boolean protectedEntry, String inherited) {}
  public record Privilege(QName key,String description,boolean abstractPrivilege,List<Privilege> children) {
    public Privilege {
      Objects.requireNonNull(key);
      if (description == null || description.isBlank()) throw new IllegalArgumentException("Missing privilege description");
      children = List.copyOf(children);
      // Check transitive containment as the policy is built. A read-only resource
      // need not support write. As soon as it does, the full aggregate is mandatory.
      var below = new HashSet<QName>();
      for (var child : children) child.collect(below);
      if (below.contains(key)) throw new IllegalArgumentException("Recursive privilege");
      if (DAV.equals(key.getNamespaceURI())) {
        var forbidden = switch (key.getLocalPart()) {
          case "read-acl" -> List.of("read","write","write-acl","write-properties","write-content","read-current-user-privilege-set");
          case "write-acl" -> List.of("write","read","read-acl","read-current-user-privilege-set");
          case "read-current-user-privilege-set" -> List.of("write","read","read-acl","write-acl");
          case "write" -> List.of("read","read-acl","read-current-user-privilege-set");
          case "read" -> List.of("write","write-acl","write-properties","write-content");
          default -> List.<String>of();
        };
        for (String name : forbidden)
          if (below.contains(d(name))) throw new IllegalArgumentException("Prohibited aggregation");
        if (key.equals(d("write")) && !below.containsAll(Set.of(d("bind"),d("unbind"),d("write-properties"),d("write-content"))))
          throw new IllegalArgumentException("Incomplete DAV:write");
      }
    }

    private void collect(Set<QName> names) {
      names.add(key);
      for (var child : children) child.collect(names);
    }

    public Privilege(String key,String description,boolean abstractPrivilege, Privilege... children) {
      this(d(key),description,abstractPrivilege,List.of(children));
    }
    public Privilege find(QName target) {
      if (key.equals(target)) return this;
      for (var child : children) {
        Privilege value=child.find(target);
        if (value!=null) return value;
      }
      return null;
    }
  }
  private DavAcl() {}

  public static DavException denied(String href, String privilege) {
    return new DavException(403,d("need-privileges"),href,d(privilege));
  }

  public static Map<UUID, Set<QName>> parseGrants(Element acl, UUID owner, Privilege supported,
      Function<String,UUID> lookup) {
    if (!is(acl,DAV,"acl") || !scalarText(acl).isBlank()) throw new DavException(400,null);
    var grants = new LinkedHashMap<UUID,Set<QName>>();
    for (var entry:children(acl,DAV,"ace")) {
      if (grants.size()>=1000) throw new DavException(403,d("limited-number-of-aces"));
      if (child(entry,DAV,"deny")!=null && child(entry,DAV,"grant")!=null
          || child(entry,DAV,"invert")!=null && child(entry,DAV,"principal")!=null)
        throw new DavException(400,null);
      if (child(entry,DAV,"deny")!=null) throw new DavException(403,d("grant-only"));
      if (child(entry,DAV,"invert")!=null) throw new DavException(403,d("no-invert"));
      if (child(entry,DAV,"protected")!=null) throw new DavException(403,d("no-protected-ace-conflict"));
      if (child(entry,DAV,"inherited")!=null) throw new DavException(403,d("no-inherited-ace-conflict"));
      var principal = required(entry,DAV,"principal");
      if (!scalarText(entry).isBlank() || !scalarText(principal).isBlank())
        throw new DavException(400,null);
      var link = child(principal,DAV,"href");
      if (link==null || children(principal,DAV,"href","all","authenticated","unauthenticated","property","self").size()!=1) throw new DavException(403,d("allowed-principal"));
      UUID id=lookup.apply(scalarText(link));
      if (id==null) throw new DavException(403,d("recognized-principal"));
      if (id.equals(owner)) throw new DavException(403,d("no-protected-ace-conflict"));
      var privileges=new LinkedHashSet<QName>();
      var grant=required(entry,DAV,"grant");
      var requested=children(grant,DAV,"privilege");
      if (requested.isEmpty() || !scalarText(grant).isBlank()
          || children(entry,DAV,"principal","grant").getFirst()!=principal)
        throw new DavException(400,null);
      for (var privilege:requested) {
        // The child is the requested privilege itself, including extension privileges.
        var names=children(privilege);
        if (names.size()!=1 || !scalarText(privilege).isBlank()) throw new DavException(400,null);
        QName key=name(names.getFirst());
        var known=supported.find(key);
        if (known==null) throw new DavException(403,d("not-supported-privilege"));
        if (DAV.equals(key.getNamespaceURI()) && !scalarText(names.getFirst()).isBlank())
          throw new DavException(400,null);
        if (known.abstractPrivilege) throw new DavException(403,d("no-abstract"));
        privileges.add(key);
      }
      if (grants.put(id, privileges)!=null) throw new DavException(403,d("no-ace-conflict"));
    }
    return grants;
  }

  public static void render(Element prop,QName key,Privilege supported,Collection<QName> effective,
      List<Ace> entries) {
    var value=add(prop,key);
    switch (key.getLocalPart()) {
      case "group" -> { /* No group owner. Named group grants are separate ACEs. */ }
      case "supported-privilege-set" -> describe(value,supported);
      case "current-user-privilege-set" -> privileges(value,effective);
      case "acl-restrictions" -> { add(value,d("grant-only")); add(value,d("no-invert")); }
      case "inherited-acl-set" -> entries.stream().map(Ace::inherited).filter(Objects::nonNull)
          .distinct().forEach(url->text(value,d("href"),url));
      case "acl" -> {
        for (var grant : entries) {
          var ace=add(value,d("ace"));
          text(add(ace,d("principal")),d("href"),grant.href);
          privileges(add(ace,d("grant")),grant.privileges);
          if (grant.protectedEntry) add(ace,d("protected"));
          if (grant.inherited!=null) text(add(ace,d("inherited")),d("href"),grant.inherited);
        }
      }
      default -> throw new IllegalArgumentException("Unknown ACL property");
    }
  }

  private static void privileges(Element parent,Collection<QName> names) {
    for (var key:names) add(add(parent,d("privilege")),key);
  }

  private static void describe(Element parent,Privilege grant) {
    var item=add(parent,d("supported-privilege"));
    add(add(item,d("privilege")),grant.key);
    if (grant.abstractPrivilege) add(item,d("abstract"));
    text(item,d("description"),grant.description)
        .setAttributeNS(javax.xml.XMLConstants.XML_NS_URI,"xml:lang","en");
    for (var child:grant.children) describe(item,child);
  }
}
