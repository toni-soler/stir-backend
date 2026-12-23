package org.stir.identity.evidence;

import static org.springframework.http.HttpStatus.*;

import org.stir.identity.IdentityErrors;
import org.stir.identity.IdentityProperties;

/**
 * The first look at a hostile file, without decoding it: real type from its first bytes (never the declared type or
 * name, which are not even read), size, and the dimensions its own header declares, so a decompression bomb is refused
 * before anything allocates memory for it. JPEG and PNG only: no PDF, SVG, archive or office format reaches a parser.
 */
public final class UploadInspector {
    private final IdentityProperties.Upload limits;
    public UploadInspector(IdentityProperties.Upload limits) { this.limits = limits; }

    public void check(byte[] file) {
        if (file == null || file.length == 0) throw IdentityErrors.of(BAD_REQUEST, "IDENTITY_IMAGE_REQUIRED", "a picture is required");
        if (file.length > limits.maxBytes()) throw IdentityErrors.of(PAYLOAD_TOO_LARGE, "IDENTITY_IMAGE_TOO_LARGE", "the picture is too large");
        long[] size = isPng(file) ? pngSize(file) : isJpeg(file) ? jpegSize(file) : null;
        if (size == null) throw IdentityErrors.of(UNSUPPORTED_MEDIA_TYPE, "IDENTITY_IMAGE_TYPE", "only JPEG or PNG pictures are accepted");
        if (size[0] > limits.maxSide() || size[1] > limits.maxSide() || size[0] * size[1] > limits.maxPixels())
            throw IdentityErrors.of(PAYLOAD_TOO_LARGE, "IDENTITY_IMAGE_TOO_LARGE", "the picture has too many pixels");
        if (Math.min(size[0], size[1]) < limits.minSide()) throw IdentityErrors.of(BAD_REQUEST, "IDENTITY_IMAGE_TOO_SMALL", "the picture is too small to read");
    }

    private static int u8(byte[] b, int i) { return b[i] & 0xFF; }
    private static int u16(byte[] b, int i) { return u8(b, i) << 8 | u8(b, i + 1); }
    private static long u32(byte[] b, int i) { return (long) u16(b, i) << 16 | u16(b, i + 2); }
    private static boolean isJpeg(byte[] b) { return b.length > 4 && u8(b, 0) == 0xFF && u8(b, 1) == 0xD8 && u8(b, 2) == 0xFF; }
    private static boolean isPng(byte[] b) { return b.length > 33 && u32(b, 0) == 0x89504E47L && u32(b, 4) == 0x0D0A1A0AL; }

    private static long[] pngSize(byte[] b) { return u32(b, 8) == 13 && u32(b, 12) == 0x49484452L ? new long[] {u32(b, 16), u32(b, 20)} : null; }

    /** Walks the segments to the frame header; anything malformed on the way is not a picture. */
    private static long[] jpegSize(byte[] b) {
        int at = 2;
        while (at + 9 < b.length) {
            if (u8(b, at) != 0xFF) return null;
            int marker = u8(b, at + 1);
            if (marker == 0xFF) { at++; continue; }
            if (marker == 0xD9 || marker == 0xDA) return null;
            if (marker == 0x01 || marker >= 0xD0 && marker <= 0xD7) { at += 2; continue; }
            int length = u16(b, at + 2);
            if (length < 2) return null;
            if (marker >= 0xC0 && marker <= 0xCF && marker != 0xC4 && marker != 0xC8 && marker != 0xCC) return new long[] {u16(b, at + 7), u16(b, at + 5)};
            at += 2 + length;
        }
        return null;
    }
}
