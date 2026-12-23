package org.stir.identity.provider;

import java.time.LocalDate;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Reads an ICAO 9303 machine-readable zone (TD1 cards, TD3 passports) out of the engine's candidate readings. A reading
 * counts only if the check digits of the number, the birth date and the expiry date are all right. Check digits catch
 * misreadings; they do not prove that a document is genuine, and nothing here claims it.
 */
public final class MrzParser {
    private MrzParser() {}

    /** compositeVerified is false when the last, overall check digit could not be read or did not match. */
    public record Mrz(String type, String country, String number, String nationalId, LocalDate birth, LocalDate expiry, boolean compositeVerified) {
        @Override public String toString() { return "Mrz[" + type + "," + country + "]"; }
    }

    private static final Pattern TD1_FIRST = Pattern.compile("^([IAC][A-Z<])([A-Z<0-9]{3})([A-Z0-9<]{9})([A-Z0-9])(.{0,17})$");
    private static final Pattern TD1_SECOND = Pattern.compile("^([A-Z0-9]{6})([A-Z0-9])([MFX<])([A-Z0-9]{6})([A-Z0-9])([A-Z<0-9]{3})(.{0,14})$");
    private static final Pattern TD3_FIRST = Pattern.compile("^P[A-Z<]([A-Z<0-9]{3})[A-Z<].{10,}$");
    private static final Pattern TD3_SECOND = Pattern.compile("^([A-Z0-9<]{9})([A-Z0-9])([A-Z<0-9]{3})([A-Z0-9]{6})([A-Z0-9])([MFX<])([A-Z0-9]{6})([A-Z0-9])(.{0,18})$");
    private static final Pattern SPANISH_ID = Pattern.compile("^([0-9XYZ][0-9]{7})([A-Z])");
    private static final String SPANISH_LETTERS = "TRWAGMYFPDXBNJZSQVHLCKE";
    private static final int[] WEIGHTS = {7, 3, 1};
    private static final Map<String, String> ISO = new HashMap<>();
    static {
        for (String code : Locale.getISOCountries()) ISO.put(Locale.of("", code).getISO3Country(), code);
        ISO.put("D", "DE");
    }

    /** The best valid reading: one whose overall check digit also matches, if there is any. */
    public static Optional<Mrz> parse(List<List<String>> readings, LocalDate today) {
        Mrz partial = null;
        for (var lines : readings) for (int i = 0; i + 1 < lines.size(); i++) {
            Mrz found = passport(lines.get(i), lines.get(i + 1), today);
            if (found == null) found = card(lines.get(i), lines.get(i + 1), today);
            if (found == null) continue;
            if (found.compositeVerified()) return Optional.of(found);
            if (partial == null) partial = found;
        }
        return Optional.ofNullable(partial);
    }

    private static Mrz card(String first, String second, LocalDate today) {
        Matcher a = TD1_FIRST.matcher(first), b = TD1_SECOND.matcher(second);
        if (!a.matches() || !b.matches()) return null;
        String country = country(a.group(2)), number = a.group(3), numberCheck = digits(a.group(4));
        String birth = digits(b.group(1)), birthCheck = digits(b.group(2)), expiry = digits(b.group(4)), expiryCheck = digits(b.group(5));
        if (country == null || !ok(number, numberCheck) || !ok(birth, birthCheck) || !ok(expiry, expiryCheck)) return null;
        String optional = filled(a.group(5)), tail = b.group(7), last = tail.isEmpty() ? "" : digits(tail.substring(tail.length() - 1));
        String composite = number + numberCheck + pad(optional, 15) + birth + birthCheck + expiry + expiryCheck
            + pad(filled(tail.isEmpty() ? "" : tail.substring(0, tail.length() - 1)), 11);
        String type = a.group(1).equals("IR") || a.group(1).startsWith("A") ? "RESIDENCE_PERMIT" : "ID_CARD";
        return build(type, country, number, optional, birth, expiry, ok(composite, last), today);
    }

    private static Mrz passport(String first, String second, LocalDate today) {
        Matcher a = TD3_FIRST.matcher(first), b = TD3_SECOND.matcher(second);
        if (!a.matches() || !b.matches()) return null;
        String country = country(a.group(1)), number = b.group(1), numberCheck = digits(b.group(2));
        String birth = digits(b.group(4)), birthCheck = digits(b.group(5)), expiry = digits(b.group(7)), expiryCheck = digits(b.group(8));
        if (country == null || !ok(number, numberCheck) || !ok(birth, birthCheck) || !ok(expiry, expiryCheck)) return null;
        String tail = b.group(9), personal = "";
        boolean verified = false;
        if (tail.length() >= 2) {
            String last = digits(tail.substring(tail.length() - 1)), personalCheck = digits(tail.substring(tail.length() - 2, tail.length() - 1));
            personal = filled(tail.substring(0, tail.length() - 2));
            String fixed = number + numberCheck + birth + birthCheck + expiry + expiryCheck + pad(personal, 14);
            // The personal number's own check digit may be a filler when there is no personal number.
            verified = ok(fixed + (Character.isDigit(personalCheck.charAt(0)) ? personalCheck : "<"), last);
        }
        return build("PASSPORT", country, number, personal, birth, expiry, verified, today);
    }

    private static Mrz build(String type, String country, String number, String optional, String birth, String expiry, boolean composite, LocalDate today) {
        LocalDate born = date(birth, today), expires = date(expiry, null);
        if (born == null || expires == null) return null;
        return new Mrz(type, country, number.replace("<", ""), "ES".equals(country) ? spanishId(optional) : null, born, expires, composite);
    }

    /** Spanish cards and passports carry the personal number (DNI/NIE), which outlives a renewal; its letter is a check. */
    static String spanishId(String optional) {
        Matcher m = SPANISH_ID.matcher(optional);
        if (!m.find()) return null;
        String number = m.group(1);
        int first = "XYZ".indexOf(number.charAt(0));
        long value = Long.parseLong(first >= 0 ? first + number.substring(1) : number);
        return SPANISH_LETTERS.charAt((int) (value % 23)) == m.group(2).charAt(0) ? number + m.group(2) : null;
    }

    /** ICAO check digit: weights 7-3-1, letters 10-35, filler 0. */
    static int checkDigit(String text) {
        int sum = 0;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            sum += (c == '<' ? 0 : Character.isDigit(c) ? c - '0' : c - 'A' + 10) * WEIGHTS[i % 3];
        }
        return sum % 10;
    }
    private static boolean ok(String text, String check) {
        return check.length() == 1 && Character.isDigit(check.charAt(0)) && checkDigit(text) == check.charAt(0) - '0';
    }

    /** Where only a digit can stand, the letters OCR confuses with it. */
    private static String digits(String text) {
        return text.replace('O', '0').replace('Q', '0').replace('D', '0').replace('I', '1').replace('L', '1').replace('J', '1').replace('Z', '2')
            .replace('S', '5').replace('G', '6').replace('T', '7').replace('B', '8');
    }
    private static String country(String code) {
        return ISO.get(code.replace('0', 'O').replace('1', 'I').replace('5', 'S').replace('8', 'B').replace("<", ""));
    }
    /** The content before the filler; OCR often reads a filler sign as K, and drops or adds some. */
    private static String filled(String text) {
        int end = text.indexOf('<');
        String content = end < 0 ? text : text.substring(0, end);
        return content.matches("K+") ? "" : content;
    }
    private static String pad(String text, int length) { return text.length() >= length ? text : text + "<".repeat(length - text.length()); }

    /** Two-digit years: a birth date is never in the future, an expiry date is always in this century. */
    private static LocalDate date(String yymmdd, LocalDate bornBefore) {
        try {
            LocalDate date = LocalDate.of(2000 + Integer.parseInt(yymmdd.substring(0, 2)), Integer.parseInt(yymmdd.substring(2, 4)), Integer.parseInt(yymmdd.substring(4, 6)));
            return bornBefore != null && date.isAfter(bornBefore) ? date.minusYears(100) : date;
        } catch (RuntimeException invalid) { return null; }
    }
}
