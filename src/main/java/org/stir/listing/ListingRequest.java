package org.stir.listing;

import jakarta.validation.constraints.*;
import java.math.BigDecimal;

public record ListingRequest(
    @NotNull @Pattern(regexp="OFFER|WANTED") String direction,
    @NotBlank @Size(max=160) String title,
    @NotBlank @Size(max=8000) String description,
    @NotBlank @Size(max=40) String category,
    @NotBlank @Size(max=40) String resourceKind,
    @Size(max=160) String location,
    @PositiveOrZero Long version,
    java.util.UUID referenceDefinitionId,
    @PositiveOrZero BigDecimal indicativeAmount,
    @PositiveOrZero BigDecimal indicativeQuantity,
    @Size(max=40) String indicativeUnitLabel,
    @Size(max=60) String indicativeUnitRef,
    boolean shareReferenceObservation,
    @jakarta.validation.Valid ListingDetails details,
    @Pattern(regexp=ListingTranslationRequest.LOCALE) String defaultLocale,
    @Size(max=ListingTranslationRequest.MAX_TRANSLATIONS) java.util.List<@jakarta.validation.Valid @NotNull ListingTranslationRequest> translations
) {
    /** Without languages: an update keeps the listing's current languages (MULTILINGUAL_LISTINGS.md). */
    public ListingRequest(String direction,String title,String description,String category,String resourceKind,String location,Long version,
            java.util.UUID referenceDefinitionId,BigDecimal indicativeAmount,BigDecimal indicativeQuantity,String indicativeUnitLabel,
            String indicativeUnitRef,boolean shareReferenceObservation,ListingDetails details) {
        this(direction,title,description,category,resourceKind,location,version,referenceDefinitionId,indicativeAmount,indicativeQuantity,
            indicativeUnitLabel,indicativeUnitRef,shareReferenceObservation,details,null,null);
    }
    public ListingRequest(String direction,String title,String description,String category,String resourceKind,String location,Long version,
            java.util.UUID referenceDefinitionId,BigDecimal indicativeAmount,BigDecimal indicativeQuantity,String indicativeUnitLabel,
            String indicativeUnitRef,boolean shareReferenceObservation) {
        this(direction,title,description,category,resourceKind,location,version,referenceDefinitionId,indicativeAmount,indicativeQuantity,
            indicativeUnitLabel,indicativeUnitRef,shareReferenceObservation,null);
    }
    public ListingDetails detailsOrNone() { return details==null ? ListingDetails.NONE : details; }
    public ListingRequest(String direction,String title,String description,String category,String resourceKind,String location,Long version) {
        this(direction,title,description,category,resourceKind,location,version,null,null,null,null,null,false);
    }
    public ListingRequest(String direction,String title,String description,String category,String resourceKind,String location,Long version,java.util.UUID referenceDefinitionId) {
        this(direction,title,description,category,resourceKind,location,version,referenceDefinitionId,null,null,null,null,false);
    }
}
