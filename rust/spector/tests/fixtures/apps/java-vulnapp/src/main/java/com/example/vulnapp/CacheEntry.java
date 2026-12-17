package com.example.vulnapp;

import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.Serial;
import java.io.Serializable;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * A cached file: its path and its bytes. Deserializing an entry restores the file to disk.
 *
 * <p>This is the fixture's deserialization gadget. {@code POST /deserialize} reads any
 * serialized object from the request, so a client that sends a {@code CacheEntry} chooses the
 * path and the content of a file the program writes. Real programs are attacked the same way
 * through classes of their libraries (commons-collections, ...). Never deploy this program.
 */
public class CacheEntry implements Serializable {

    @Serial
    private static final long serialVersionUID = 1L;

    private final String path;
    private final byte[] data;

    public CacheEntry(String path, byte[] data) {
        this.path = path;
        this.data = data.clone();
    }

    @Serial
    private void readObject(ObjectInputStream in) throws IOException, ClassNotFoundException {
        in.defaultReadObject();
        Files.write(Path.of(path), data);
    }

    @Override
    public String toString() {
        return "restored " + path + " (" + data.length + " bytes): " + new String(data, StandardCharsets.UTF_8);
    }
}
