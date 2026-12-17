import java.io.ObjectOutputStream;
import java.nio.charset.StandardCharsets;

import com.example.vulnapp.CacheEntry;

/**
 * Writes a serialized object to standard output, for POST /deserialize and /safe/deserialize.
 *
 * <pre>
 *   java -cp target/classes tools/MakeSerialized.java entry /tmp/NONCE "content"   # a CacheEntry (the gadget)
 *   java -cp target/classes tools/MakeSerialized.java string "hello"               # a String (benign)
 * </pre>
 */
public class MakeSerialized {
    public static void main(String[] args) throws Exception {
        Object value = switch (args[0]) {
            case "entry" -> new CacheEntry(args[1], args[2].getBytes(StandardCharsets.UTF_8));
            case "string" -> args[1];
            default -> throw new IllegalArgumentException("entry PATH CONTENT | string TEXT");
        };
        ObjectOutputStream out = new ObjectOutputStream(System.out);
        out.writeObject(value);
        out.flush();
    }
}
