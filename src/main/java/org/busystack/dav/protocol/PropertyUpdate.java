package org.busystack.dav.protocol;

import static org.busystack.dav.protocol.DavXml.*;
import java.util.*;
import java.util.function.Predicate;
import javax.xml.namespace.QName;
import org.w3c.dom.Element;

/** RFC 4918 ordered edits. Apply the result only after validation in the caller's transaction. */
public final class PropertyUpdate {
  public record Edit(QName name, byte[] xml) {
    public boolean remove() { return xml == null; }
  }

  private final List<Edit> edits;
  private final Map<QName,Integer> statuses;
  private PropertyUpdate(List<Edit> edits, Map<QName,Integer> statuses) {
    this.edits=List.copyOf(edits);
    this.statuses=Collections.unmodifiableMap(new LinkedHashMap<>(statuses));
  }

  public static PropertyUpdate parseRequest(Element request, Predicate<QName> protectedName) {
    if (!is(request,DAV,"propertyupdate")) throw new DavException(400,null);
    if (!scalarText(request).isBlank()) throw new DavException(400,null);
    var changes=new ArrayList<Edit>();
    var results=new LinkedHashMap<QName,Integer>();
    for (var action:children(request,DAV,"set","remove")) {
      boolean remove=is(action,DAV,"remove");
      // DAV:prop is an open property list. Only filter command elements above that boundary.
      var wrapper=required(action,DAV,"prop");
      if (!scalarText(action).isBlank() || !scalarText(wrapper).isBlank())
        throw new DavException(400,null);
      var props=children(wrapper);
      if (props.isEmpty()) throw new DavException(400,null);
      for (var prop:props) {
        var key=name(prop);
        if (remove&&(!children(prop).isEmpty()||!prop.getTextContent().isBlank()))
          throw new DavException(400,null);
        if (changes.size()>=256) throw new DavException(413,null);
        changes.add(new Edit(key,remove?null:propertyBytes(prop)));
        results.put(key,protectedName.test(key)?403:200);
      }
    }
    if (changes.isEmpty()) throw new DavException(400,null);
    if (results.containsValue(403)) results.replaceAll((key,code)->code==200?424:code);
    return new PropertyUpdate(changes,results);
  }

  public boolean accepted(){return !statuses.containsValue(403);}

  public List<Edit> edits() {
    if (!accepted()) throw new IllegalStateException("Property update rejected");
    return edits;
  }

  public Map<QName,byte[]> apply(Map<QName,byte[]> original) {
    var updated=new LinkedHashMap<>(original);
    for (var edit:edits()) {
      if (edit.remove()) updated.remove(edit.name());
      else updated.put(edit.name(),edit.xml());
    }
    if (updated.size()>256||updated.values().stream().mapToLong(value->value.length).sum()>MAX_REQUEST)
      throw new DavException(507,null);
    return updated;
  }

  /** Store a complete bounded property set without flattening XML attributes or mixed content. */
  public static byte[] encode(Map<QName,byte[]> values) {
    if (values.isEmpty()) return null;
    var props=add(document(),d("prop"));
    for (var entry:values.entrySet()) {
      var value=parse(entry.getValue());
      if (!entry.getKey().equals(name(value))) throw new IllegalArgumentException("Property name mismatch");
      appendCopy(props,value);
    }
    byte[] stored=bytes(props.getOwnerDocument());
    if (stored.length>MAX_REQUEST) throw new DavException(507,null);
    parse(stored);
    return stored;
  }

  public static Map<QName,byte[]> decode(byte[] bytes) {
    var result=new LinkedHashMap<QName,byte[]>();
    if (bytes==null) return result;
    var props=parse(bytes);
    if (!is(props,DAV,"prop")) throw new IllegalStateException("Invalid stored property set");
    for (var value:children(props))
      if (result.put(name(value),propertyBytes(value))!=null)
        throw new IllegalStateException("Duplicate stored property");
    return result;
  }

  public byte[] response(String href) {
    var root=add(document(),d("multistatus"));
    var target=add(root,d("response"));
    text(target,d("href"),href);
    for (int status:new LinkedHashSet<>(statuses.values())) {
      var group=add(target,d("propstat"));
      var props=add(group,d("prop"));
      statuses.forEach((name,code)->{if(code==status)add(props,name);});
      text(group,d("status"),switch(status) {
        case 200 -> "HTTP/1.1 200 OK";
        case 403 -> "HTTP/1.1 403 Forbidden";
        default -> "HTTP/1.1 424 Failed Dependency";
      });
      if(status==403)add(add(group,d("error")),d("cannot-modify-protected-property"));
    }
    return bytes(root.getOwnerDocument());
  }
}
