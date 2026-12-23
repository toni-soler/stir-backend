package org.stir.identity.evidence;

import java.io.IOException;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import java.util.stream.Stream;

/** One file per picture on a volume of its own (stir-main deploy/compose.identity.yml), named only by a random id. */
public final class FileEvidenceStore implements EvidenceStore {
    private final Path root;

    public FileEvidenceStore(String directory) {
        root = Path.of(directory).toAbsolutePath().normalize();
        try {
            Files.createDirectories(root);
            if (FileSystems.getDefault().supportedFileAttributeViews().contains("posix"))
                Files.setPosixFilePermissions(root, PosixFilePermissions.fromString("rwx------"));
        } catch (IOException e) { throw new IllegalStateException("The identity evidence directory cannot be used: " + root); }
    }

    /** A UUID is the only input, so no name can lead outside the directory. */
    private Path path(UUID id) { return root.resolve(id + ".sealed"); }

    @Override public void put(UUID id, byte[] sealed) {
        try { Files.write(path(id), sealed, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE); }
        catch (IOException e) { delete(id); throw new IllegalStateException("Evidence could not be stored"); }
    }
    @Override public byte[] get(UUID id) {
        try { return Files.readAllBytes(path(id)); }
        catch (NoSuchFileException gone) { return null; }
        catch (IOException e) { throw new IllegalStateException("Evidence could not be read"); }
    }
    @Override public boolean delete(UUID id) {
        try { Files.deleteIfExists(path(id)); return true; } catch (IOException e) { return false; }
    }

    private List<Path> writtenBefore(Instant limit) {
        try (Stream<Path> files = Files.list(root)) {
            return files.filter(file -> {
                try { return Files.isRegularFile(file) && Files.getLastModifiedTime(file).toInstant().isBefore(limit); }
                catch (IOException vanished) { return false; }
            }).toList();
        } catch (IOException e) { throw new IllegalStateException("The identity evidence directory cannot be read"); }
    }
    @Override public int deleteWrittenBefore(Instant limit) {
        int deleted = 0;
        for (Path file : writtenBefore(limit)) try { if (Files.deleteIfExists(file)) deleted++; } catch (IOException retriedNextTime) { }
        return deleted;
    }
    @Override public long countWrittenBefore(Instant limit) { return writtenBefore(limit).size(); }
    @Override public boolean writable() { return Files.isDirectory(root) && Files.isWritable(root); }
}
