package org.stir.listing;

import jakarta.validation.constraints.*;

/** One language of a listing: its locale and the title and description in that language. */
public record ListingTranslationRequest(
    @NotBlank @Pattern(regexp=ListingTranslationRequest.LOCALE) String locale,
    @NotBlank @Size(max=160) String title,
    @NotBlank @Size(max=8000) String description
) {
    /** A language, optionally with a region: es, en, pt-BR, en-GB. */
    public static final String LOCALE="[a-z]{2,3}(-[A-Z]{2})?";
    /** Besides the default language. */
    public static final int MAX_TRANSLATIONS=12;
}
