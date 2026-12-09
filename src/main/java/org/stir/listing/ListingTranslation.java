package org.stir.listing;

import jakarta.persistence.*;
import java.util.UUID;

/** A listing's title and description in a language other than its default one (MULTILINGUAL_LISTINGS.md).
 * Written only through ListingService by the listing's owner; a reader whose language has none reads the
 * default text. */
@Embeddable
public class ListingTranslation {
    @Column(name="tenant_id", nullable=false) public UUID tenantId;
    @Column(nullable=false, length=10) public String locale;
    @Column(nullable=false, length=160) public String title;
    @Column(nullable=false, length=8000) public String description;
    public ListingTranslation() {}
    ListingTranslation(UUID tenantId, String locale, String title, String description) {
        this.tenantId=tenantId; this.locale=locale; this.title=title; this.description=description;
    }
}
