package org.stir.identity;

import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.security.*;
import java.time.*;
import java.util.*;
import java.util.function.IntFunction;
import java.util.stream.*;
import javax.imageio.ImageIO;
import org.stir.identity.evidence.EvidenceKind;
import org.stir.identity.keys.LocalKeyManagementService;
import org.stir.identity.provider.IdentityEngine;
import org.stir.identity.provider.IdentityVerificationProvider;

/** Synthetic keys, pictures and readings. The names and numbers are ICAO's specimen or generated; nobody is real. */
final class IdentityFixtures {
    private IdentityFixtures() {}
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Map<String, String> MATERIAL = new HashMap<>();

    /** The same version always has the same key within a test run, like a real keyring before and after a rotation. */
    static String keyring(int active, int... versions) {
        return "{\"wrapping\":" + family(active, versions, v -> '"' + material("w" + v) + '"') + ",\"fingerprint\":" + family(active, versions, v -> '"' + material("f" + v) + '"')
            + ",\"signing\":" + family(active, versions, v -> material("s" + v)) + "}";
    }
    private static String family(int active, int[] versions, IntFunction<String> key) {
        return "{\"active\":" + active + ",\"keys\":{" + Arrays.stream(versions).mapToObj(v -> "\"" + v + "\":" + key.apply(v)).collect(Collectors.joining(",")) + "}}";
    }
    private static String material(String name) {
        return MATERIAL.computeIfAbsent(name, n -> {
            try {
                if (n.startsWith("s")) {
                    KeyPair pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
                    return "{\"private\":\"" + b64(pair.getPrivate().getEncoded()) + "\",\"public\":\"" + b64(pair.getPublic().getEncoded()) + "\"}";
                }
                byte[] key = new byte[32]; RANDOM.nextBytes(key);
                return b64(key);
            } catch (GeneralSecurityException e) { throw new IllegalStateException(e); }
        });
    }
    static String b64(byte[] bytes) { return Base64.getEncoder().encodeToString(bytes); }
    static LocalKeyManagementService keys(int active, int... versions) { return new LocalKeyManagementService(keyring(active, versions)); }

    static IdentityProperties properties() {
        return new IdentityProperties(true, "osTRIS Identity", "", new IdentityProperties.Keys(IdentityProperties.KeyMode.KEYRING, null), "", new IdentityProperties.Engine("http://localhost:1", "x", Duration.ofSeconds(1)),
            new IdentityProperties.Retention(Duration.ofHours(2), Duration.ZERO, Duration.ofDays(3), Duration.ofDays(730), Duration.ofDays(365), Duration.ofDays(730), Duration.ofDays(180),
                Duration.ofDays(90), Duration.ofDays(180)),
            new IdentityProperties.Session(Duration.ofMinutes(20), Duration.ofMinutes(5), Duration.ofMinutes(30), 10, 4),
            new IdentityProperties.Upload(8 << 20, 8000, 40_000_000, 300), new IdentityProperties.Decision("sface-cos-2026.1", 0.42, 0.25, 0.15, 3),
            new IdentityProperties.Simulator(false, "VERIFIED"));
    }

    static byte[] picture(String format, int width, int height) {
        try {
            var image = new BufferedImage(width, height, BufferedImage.TYPE_INT_RGB);
            for (int i = 0; i < 50; i++) image.setRGB(RANDOM.nextInt(width), RANDOM.nextInt(height), RANDOM.nextInt());
            var out = new ByteArrayOutputStream();
            ImageIO.write(image, format, out);
            return out.toByteArray();
        } catch (java.io.IOException e) { throw new IllegalStateException(e); }
    }
    static byte[] picture() { return picture("png", 400, 400); }

    static int check(String text) {
        int sum = 0;
        for (int i = 0; i < text.length(); i++) sum += Character.getNumericValue(text.charAt(i) == '<' ? '0' : text.charAt(i)) * new int[] {7, 3, 1}[i % 3];
        return sum % 10;
    }
    static String dni(int number) { return String.format("%08d", number) + "TRWAGMYFPDXBNJZSQVHLCKE".charAt(number % 23); }
    static String pad(String text, int length) { return text + "<".repeat(length - text.length()); }

    static List<String> card(String country, String number, String personal, String birth, String expiry) {
        String first = pad("ID" + country + number + check(number) + personal, 30);
        String second = pad(birth + check(birth) + "F" + expiry + check(expiry) + country, 29);
        return List.of(first, second + check(first.substring(5) + second.substring(0, 7) + second.substring(8, 15) + second.substring(18)), pad("ERIKSSON<<ANNA<MARIA", 30));
    }
    static List<String> passport(String country, String number, String personal, String birth, String expiry) {
        String filled = pad(personal, 14), second = number + check(number) + country + birth + check(birth) + "F" + expiry + check(expiry) + filled + check(filled);
        return List.of(pad("P<" + country + "ERIKSSON<<ANNA<MARIA", 44), second + check(second.substring(0, 10) + second.substring(13, 20) + second.substring(21)));
    }

    /** An engine that reads what a test tells it to, and redraws a picture as the real one does. */
    static final class FakeEngine implements IdentityEngine {
        List<String> printed;
        List<String> mrz = card("ESP", "BAA000589", dni(12345678), "800101", "350101");
        double documentSelfie = 0.80, selfieChallenge = 0.70, turn = 0.25;
        int selfieFaces = 1;
        boolean down;
        String challenge;
        Map<EvidenceKind, byte[]> analyzed;

        void document(int dni, String number) { mrz = card("ESP", number, dni(dni), "800101", "350101"); }
        @Override public byte[] sanitize(byte[] picture) {
            if (down) throw new IdentityVerificationProvider.Unavailable("ENGINE_UNREACHABLE");
            // Redrawn, like the real one: the same pixels give the same file whatever came around them.
            try {
                var out = new ByteArrayOutputStream();
                ImageIO.write(ImageIO.read(new java.io.ByteArrayInputStream(picture)), "png", out);
                return out.toByteArray();
            } catch (java.io.IOException e) { throw new PictureRefused("IMAGE_UNREADABLE"); }
        }
        @Override public Reading analyze(Map<EvidenceKind, byte[]> pictures) {
            if (down) throw new IdentityVerificationProvider.Unavailable("ENGINE_UNREACHABLE");
            analyzed = pictures;
            var number = mrz.getFirst().replace("<", " ").substring(5).trim();
            var tokens = printed != null ? printed : Stream.of(number.length() < 9 ? "SPECIMEN" : number.substring(0, 9), number.length() > 10 ? number.substring(10) : "SPECIMEN", "SPECIMEN").toList();
            return new Reading(1, List.of(mrz), tokens, selfieFaces, 0.0, selfieFaces, "TURN_RIGHT".equals(challenge) ? -turn : turn, documentSelfie, selfieChallenge, "yunet-test", "sface-test");
        }
        @Override public Map<String, Object> versions() { return down ? null : Map.of("engine", "test"); }
    }

    static final class MovingClock extends Clock {
        Instant now = Instant.now();
        void forward(Duration by) { now = now.plus(by); }
        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) { return this; }
        @Override public Instant instant() { return now; }
    }
}
