package org.busystack.dav.identity;

import static org.busystack.dav.protocol.DavXml.*;

import java.util.*;
import java.util.function.Function;
import javax.xml.namespace.QName;
import org.busystack.dav.http.DavUris;
import org.busystack.dav.protocol.DavException;
import org.busystack.dav.protocol.DavAcl;
import org.busystack.dav.protocol.ExpandProperty;
import org.springframework.jdbc.core.JdbcTemplate;
import org.w3c.dom.Element;

/** A request's visible account and group principals. Domains supply any additional grant visibility. */
public final class PrincipalDirectory {
  private record Principal(UUID id, String label, boolean group, UUID owner) {}
  public record Result(int status, Element body) {}
  public static final List<QName> REPORTS = List.of(d("expand-property"), d("principal-property-search"),
      d("principal-search-property-set"), d("principal-match"), d("acl-principal-prop-set"));
  // Principal views are read-only. Visibility is checked before rendering an ACL or its principals.
  private static final DavAcl.Privilege DIRECTORY_RIGHTS = new DavAcl.Privilege(
      "all", "All rights on this read-only view", false,
      new DavAcl.Privilege("read", "Read this visible principal", false,
          new DavAcl.Privilege("read-current-user-privilege-set", "Read own privileges", true)),
      new DavAcl.Privilege("read-acl", "Read the protected access list", false));
  private static final List<QName> EFFECTIVE = List.of(d("read"), d("read-acl"), d("all"));

  private final JdbcTemplate db;
  private final UUID actor;
  private final String collection;
  private final Set<UUID> grants;
  private final Function<UUID, Map<QName,String>> extras;
  private Map<UUID, Principal> visible;
  private Map<UUID,Set<UUID>> groups;

  public PrincipalDirectory(JdbcTemplate db, UUID actor, String collection, Set<UUID> grants,
      Function<UUID, Map<QName,String>> extras) {
    this.db = db;
    this.actor = actor;
    this.collection = collection;
    this.grants = Set.copyOf(grants);
    this.extras = extras;
  }

  public String href(UUID id) { return id == null ? collection : collection + id + "/"; }

  public UUID target(String rawPath) {
    String base = java.net.URI.create(collection).getRawPath();
    if (rawPath.equals(base) || rawPath.equals(base.substring(0, base.length()-1))) return null;
    if (!rawPath.startsWith(base)) throw new DavException(404,null);
    String segment = rawPath.substring(base.length());
    if (segment.endsWith("/")) segment = segment.substring(0,segment.length()-1);
    String name = DavUris.decode(segment);
    try {
      UUID id = UUID.fromString(name);
      if (!name.equals(id.toString())) throw new DavException(404,null);
      require(id);
      return id;
    } catch (IllegalArgumentException invalid) {
      throw new DavException(404,null);
    }
  }

  /** Resolve a known URL for a new grant without making the whole directory searchable. */
  public UUID grantTarget(String href, java.net.URI base) {
    try {
      String raw = DavUris.rawPath(href,base);
      String prefix = java.net.URI.create(collection).getRawPath();
      if (!raw.startsWith(prefix)) return null;
      String segment=raw.substring(prefix.length());
      if (segment.endsWith("/")) segment=segment.substring(0,segment.length()-1);
      String name = DavUris.decode(segment);
      UUID id=UUID.fromString(name);
      if (!id.toString().equals(name)) return null;
      var rows=db.queryForList("SELECT id FROM public.accounts WHERE id=? AND enabled FOR SHARE",UUID.class,id);
      if (!rows.isEmpty()) return id;
      load();
      return groups.containsKey(id) ? id : null;
    } catch (IllegalArgumentException malformed) {
      return null;
    } catch (DavException failure) {
      if (failure.status()==400 || failure.status()==403) return null;
      throw failure;
    }
  }

  private void load() {
    if (visible != null) return;
    var ids = new LinkedHashSet<>(grants);
    ids.add(actor);
    var found = new LinkedHashMap<UUID, Principal>();
    var membership = new LinkedHashMap<UUID, Set<UUID>>();
    var authorized = db.query("""
        SELECT g.id,g.name,g.created_by FROM public.sharing_groups g
        WHERE g.created_by=? OR EXISTS (SELECT FROM public.sharing_group_members m
            WHERE m.group_id=g.id AND m.account_id=?) OR g.id=ANY(?::uuid[])
        ORDER BY g.id LIMIT 1001
        """, (rs,n) -> new Principal(rs.getObject(1,UUID.class), rs.getString(2),true,
            rs.getObject(3,UUID.class)), actor,actor, array(ids));
    if (authorized.size()>1000) throw limit();
    for (var group : authorized) {
      found.put(group.id,group);
      ids.add(group.owner);
      membership.put(group.id,new LinkedHashSet<>());
    }
    if (!membership.isEmpty()) {
      db.query("""
          SELECT m.group_id, m.account_id FROM public.sharing_group_members m
          JOIN public.accounts a ON m.account_id=a.id AND a.enabled
          WHERE m.group_id=ANY(?::uuid[]) ORDER BY m.group_id,m.account_id LIMIT 10001
          """, (org.springframework.jdbc.core.RowCallbackHandler) rs -> {
            UUID user = rs.getObject(2,UUID.class);
            membership.get(rs.getObject(1,UUID.class)).add(user);
            ids.add(user);
          }, array(membership.keySet()));
      if (membership.values().stream().mapToInt(Set::size).sum()>10000) throw limit();
    }
    for (var user : db.query("""
        SELECT id,display_name FROM public.accounts WHERE enabled AND id=ANY(?::uuid[])
        ORDER BY id LIMIT 10001
        """, (rs,n) -> new Principal(rs.getObject(1,UUID.class),rs.getString(2),false,
            rs.getObject(1,UUID.class)),array(ids))) found.put(user.id,user);
    if (found.size()>10000) throw limit();
    if (!found.containsKey(actor)) throw new DavException(403,null);
    groups = membership;
    visible = found;
  }

  private static String array(Set<UUID> ids) {
    return "{" + String.join(",",ids.stream().map(UUID::toString).toList()) + "}";
  }
  private static DavException limit() { return new DavException(507,d("number-of-matches-within-limits")); }
  private Principal require(UUID id) {
    load();
    var result = visible.get(id);
    if (result==null) throw new DavException(404,null);
    return result;
  }

  private Set<UUID> viewPrincipals(Principal principal) {
    var ids = new LinkedHashSet<UUID>();
    if (principal != null && visible.containsKey(principal.owner)) ids.add(principal.owner);
    ids.add(actor);
    return ids;
  }

  public void describe(Element parent, UUID id, Element selection, int depth) {
    load();
    var principal = id==null ? null : require(id);
    var custom = principal==null || principal.group ? Map.<QName,String>of() : extras.apply(id);
    var supported = new LinkedHashSet<>(List.of(d("displayname"),d("resourcetype"),d("owner"),
        d("current-user-principal"),d("principal-collection-set"),d("supported-report-set")));
    supported.addAll(DavAcl.PROPERTIES);
    if (principal!=null) {
      supported.addAll(List.of(d("principal-URL"),d("alternate-URI-set"),d("group-membership")));
      if (principal.group) supported.add(d("group-member-set"));
      supported.addAll(custom.keySet());
    }
    var response = add(parent,d("response"));
    text(response,d("href"),href(id));
    boolean names = selection!=null && child(selection,DAV,"propname")!=null;
    var explicit = selection==null ? null : child(selection,DAV,"prop");
    var requested = new LinkedHashSet<QName>();
    if (names) requested.addAll(supported);
    else if (explicit!=null) children(explicit).forEach(p -> requested.add(name(p)));
    else {
      requested.add(d("displayname"));
      requested.add(d("resourcetype"));
      var include = selection==null ? null : child(selection,DAV,"include");
      if (include!=null) children(include).forEach(p -> requested.add(name(p)));
    }
    for (boolean ok : List.of(true,false)) {
      var keys = requested.stream().filter(k -> supported.contains(k)==ok).toList();
      if (keys.isEmpty() && !(ok && requested.isEmpty())) continue;
      var stat = add(response,d("propstat"));
      var values = add(stat,d("prop"));
      for (var key : keys) {
        if (names || !ok) { add(values,key); continue; }
        if (custom.containsKey(key)) { text(add(values,key),d("href"),custom.get(key)); continue; }
        if (DavAcl.PROPERTIES.contains(key)) {
          var grants = viewPrincipals(principal).stream()
              .map(who -> new DavAcl.Ace(href(who), Set.of(d("all")), true, null)).toList();
          DavAcl.render(values,key,DIRECTORY_RIGHTS,EFFECTIVE,grants);
          continue;
        }
        switch (key.getLocalPart()) {
          case "displayname" -> text(values,key,principal==null ? "Principals" : principal.label);
          case "resourcetype" -> add(add(values,key),principal==null ? d("collection") : d("principal"));
          case "owner" -> {
            var property = add(values,key);
            if (principal==null || visible.containsKey(principal.owner))
              text(property,d("href"),href(principal==null ? actor : principal.owner));
          }
          case "current-user-principal" -> text(add(values,key),d("href"),href(actor));
          case "principal-URL" -> text(add(values,key),d("href"),href(id));
          case "principal-collection-set" -> text(add(values,key),d("href"),collection);
          case "alternate-URI-set" -> add(values,key);
          case "group-member-set" -> {
            var set = add(values,key);
            for (var user : groups.get(id)) text(set,d("href"),href(user));
          }
          case "group-membership" -> {
            var set = add(values,key);
            groups.forEach((group,users) -> { if (users.contains(id)) text(set,d("href"),href(group)); });
          }
          case "supported-report-set" -> {
            var set = add(values,key);
            for (var report : REPORTS)
              if (!report.equals(d("principal-match")) || principal==null || principal.group)
                add(add(add(set,d("supported-report")),d("report")),report);
          }
          default -> throw new IllegalStateException();
        }
      }
      text(stat,d("status"),ok ? "HTTP/1.1 200 OK" : "HTTP/1.1 404 Not Found");
    }
    if (principal==null && depth>0)
      for (var member : visible.keySet()) describe(parent,member,selection,0);
  }

  /** RFC 3744 §9.3. The domain supplies only authorized members, excluding the collection itself. */
  public MemberMatch memberMatch(Element report, List<String> depths) {
    if (!is(report,DAV,"principal-match") || !scalarText(report).isBlank()
        || ExpandProperty.depth(depths)!=0)
      throw new DavException(400,null);
    var self = child(report,DAV,"self");
    var property = child(report,DAV,"principal-property");
    if ((self==null)==(property==null) || self!=null && !scalarText(self).isBlank()
        || property!=null && (!scalarText(property).isBlank() || children(property).size()!=1)) throw new DavException(400,null);
    var prop = child(report,DAV,"prop");
    if (prop!=null && (!scalarText(prop).isBlank()
        || children(report).indexOf(prop)<children(report).indexOf(self!=null ? self : property))) throw new DavException(400,null);
    load();
    return new MemberMatch(report,property==null ? null : name(children(property).getFirst()));
  }

  public final class MemberMatch {
    private final Element request;
    private final Element probe;
    private final QName key;
    private final Set<UUID> identities = new HashSet<>();
    private int visited;

    private MemberMatch(Element request, QName key) {
      this.request = request;
      this.key = key;
      identities.add(actor);
      groups.forEach((id,members) -> { if (members.contains(actor)) identities.add(id); });
      probe = add(document(),d("propfind"));
      if (key!=null) add(add(probe,d("prop")),key);
    }

    public boolean self() { return key==null; }

    private boolean matches(String value) {
      try {
        var id = target(DavUris.rawPath(value,java.net.URI.create(collection)));
        return id!=null && identities.contains(id);
      } catch (DavException e) {
        if (e.status()==400 || e.status()==403 || e.status()==404) return false;
        throw e;
      }
    }

    // Use the ordinary property resolver, including its live/dead property and visibility policy.
    private boolean accepts(java.util.function.BiConsumer<Element,Element> render) {
      var holder = add(document(),d("multistatus"));
      render.accept(holder,probe);
      var response = required(holder,DAV,"response");
      for (var stat : children(response,DAV,"propstat")) {
        if (!scalarText(required(stat,DAV,"status")).startsWith("HTTP/1.1 200 ")) continue;
        var value = child(required(stat,DAV,"prop"),key.getNamespaceURI(),key.getLocalPart());
        if (value!=null) for (var href : children(value,DAV,"href"))
          if (children(href).isEmpty() && matches(href.getTextContent())) return true;
      }
      return false;
    }

    public void member(Element parent,String url,java.util.function.BiConsumer<Element,Element> render) {
      if (!self()) visit(parent,url,null,render);
    }

    private void visit(Element parent,String url,UUID id,java.util.function.BiConsumer<Element,Element> render) {
      if (++visited>10000) throw limit();
      if (self() ? !identities.contains(id) : !accepts(render)) return;
      if (child(request,DAV,"prop")!=null) render.accept(parent,request);
      else {
        var response = add(parent,d("response"));
        text(response,d("href"),url);
        text(response,d("status"),"HTTP/1.1 200 OK");
      }
    }

    /** Include this directory's visible principals only when it is inside the requested tree. */
    public void principals(Element root) {
      for (UUID id : visible.keySet()) principal(root,id);
    }

    private void principal(Element root,UUID id) {
      visit(root,href(id),id,(parent,selection) -> describe(parent,id,selection,0));
    }
  }

  public static boolean handles(Element report) {
    return REPORTS.contains(name(report)) && !is(report,DAV,"expand-property");
  }

  /** Use only after authorization of the report target and, for ACL reports, its ACL. */
  public Result report(Element report, List<String> depths, boolean directory, UUID principal,
      Set<UUID> acl, ExpandProperty.Resolver resolver) {
    int depth = ExpandProperty.depth(depths);
    var root = add(document(),d("multistatus"));
    if (is(report,DAV,"expand-property") && directory) {
      var expansion = new ExpandProperty(report);
      describe(root,principal,expansion.selection(),depth);
      expansion.expand(root,resolver);
      return new Result(207,root);
    }
    if (depth!=0) throw new DavException(400,null);
    if (!scalarText(report).isBlank()) throw new DavException(400,null);
    if (is(report,DAV,"principal-search-property-set")) {
      var set = add(document(),d("principal-search-property-set"));
      var search = add(set,d("principal-search-property"));
      add(add(search,d("prop")),d("displayname"));
      text(search,d("description"),"Display name, case-insensitive substring")
          .setAttributeNS(javax.xml.XMLConstants.XML_NS_URI,"xml:lang","en");
      return new Result(200,set);
    }
    // Validate before enumerating principals. Empty scopes and zero matches must not
    // turn a malformed report into an empty successful multistatus.
    var selection = child(report,DAV,"prop");
    if (selection!=null && !scalarText(selection).isBlank()) throw new DavException(400,null);
    if (is(report,DAV,"acl-principal-prop-set") && children(report).isEmpty())
      throw new DavException(400,null);
    if (is(report,DAV,"principal-property-search")) {
      var instructions = children(report,DAV,"property-search","prop","apply-to-principal-collection-set");
      var apply = child(report,DAV,"apply-to-principal-collection-set");
      int end = instructions.size();
      if (apply!=null && (instructions.get(--end)!=apply || !scalarText(apply).isBlank()))
        throw new DavException(400,null);
      if (selection!=null && instructions.get(--end)!=selection) throw new DavException(400,null);
      if (end==0) throw new DavException(400,null);
      for (var instruction : instructions.subList(0,end)) {
        var pair = children(instruction,DAV,"prop","match");
        if (!scalarText(instruction).isBlank() || pair.size()!=2 || !is(pair.getFirst(),DAV,"prop")
            || !scalarText(pair.getFirst()).isBlank() || !is(pair.getLast(),DAV,"match"))
          throw new DavException(400,null);
      }
    }
    load();
    var result = new LinkedHashSet<UUID>();
    if (is(report,DAV,"acl-principal-prop-set")) {
      if (directory) result.addAll(viewPrincipals(principal==null ? null : require(principal)));
      else result.addAll(acl);
    } else if (is(report,DAV,"principal-property-search")) {
      var searches = children(report,DAV,"property-search");
      if (searches.isEmpty()) throw new DavException(400,null);
      boolean scope = (directory && principal==null)
          || child(report,DAV,"apply-to-principal-collection-set")!=null;
      if (scope) result.addAll(visible.keySet());
      for (var search : searches) {
        var names = children(required(search,DAV,"prop"));
        String match = scalarText(required(search,DAV,"match")).toLowerCase(Locale.ROOT);
        if (names.isEmpty() || match.length()>8192) throw new DavException(400,null);
        if (names.stream().anyMatch(p -> !is(p,DAV,"displayname"))) result.clear();
        result.removeIf(id -> !visible.get(id).label.toLowerCase(Locale.ROOT).contains(match));
      }
    } else if (is(report,DAV,"principal-match") && directory) {
      var match = memberMatch(report,depths);
      if (principal!=null) {
        if (!match.self() || !require(principal).group) throw new DavException(403,d("supported-report"));
        match.principal(root,principal);
      } else match.principals(root);
      return new Result(207,root);
    } else throw new DavException(403,d("supported-report"));
    for (var id : result) {
      // The authorized ACL can still name a disabled account. Retain that
      // already-visible URL without revealing any properties or losing its siblings.
      if (!visible.containsKey(id)) {
        var response = add(root,d("response"));
        text(response,d("href"),href(id));
        text(response,d("status"),"HTTP/1.1 404 Not Found");
      } else if (selection!=null) describe(root,id,report,0);
      else {
        var response = add(root,d("response"));
        text(response,d("href"),href(require(id).id));
        text(response,d("status"),"HTTP/1.1 200 OK");
      }
    }
    return new Result(207,root);
  }
}
