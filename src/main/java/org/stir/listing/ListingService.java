package org.stir.listing;

import es.idynamicsax.idax.security.CurrentUser;
import es.idynamicsax.idax.tenant.TenantContext;
import java.time.Instant;
import java.util.*;
import java.util.stream.Collectors;
import org.springframework.data.domain.*;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;
import org.stir.attachment.AttachmentRepository;
import org.stir.identity.RequiresIdentity;
import org.stir.participant.ParticipantProfileRepository;
import org.stir.reference.IdentityRequirementPolicyService.Operation;
import org.stir.reference.ListingEvidenceAdapter;
import static org.springframework.http.HttpStatus.*;

@Service @Transactional
public class ListingService {
    private final ListingRepository listings;
    private final JdbcTemplate jdbc;
    private final ParticipantProfileRepository profiles;
    private final AttachmentRepository attachments;
    private final ListingRevisionService revisions;
    private final ListingEvidenceAdapter evidence;
    public ListingService(ListingRepository listings, JdbcTemplate jdbc, ParticipantProfileRepository profiles, AttachmentRepository attachments,
                          ListingRevisionService revisions, ListingEvidenceAdapter evidence) {
        this.listings=listings; this.jdbc=jdbc; this.profiles=profiles; this.attachments=attachments;
        this.revisions=revisions; this.evidence=evidence;
    }

    private UUID tenant() {
        var context=TenantContext.get();
        if(context==null || context.getTenantId()==null) throw new AccessDeniedException("Tenant required");
        return context.getTenantId();
    }
    private UUID owner(CurrentUser user) {
        if(user==null || user.isService() || user.getUserId()==null) throw new AccessDeniedException("User required");
        return user.getUserId();
    }
    public Map<String,List<String>> catalogs() {
        return Map.of("categories",jdbc.queryForList("select code from stir.category order by code",String.class),
            "resourceKinds",jdbc.queryForList("select code from stir.resource_kind order by code",String.class));
    }
    private Listing entity(UUID id) {
        return listings.findByIdAndTenantId(id,tenant()).orElseThrow(()->new ResponseStatusException(NOT_FOUND,"Listing not found"));
    }
    public ListingView read(UUID id) { return read(id,null); }
    /** The counterpart note is returned only to the owner and to someone who has a negotiation on this
     * listing - the people the owner chose to share it with (STRUCTURED_TERMS_AND_NEEDS.md). */
    public ListingView read(UUID id, CurrentUser user) {
        var listing=entity(id);
        return ListingView.of(listing,displayNames(List.of(listing.ownerId)).get(listing.ownerId),mainPhotoIds(List.of(listing.id)).get(listing.id),
            mayReadCounterpartNote(listing,user));
    }
    private boolean mayReadCounterpartNote(Listing listing, CurrentUser user) {
        if(listing.counterpartNote==null || user==null || user.isService() || user.getUserId()==null) return false;
        if(listing.ownerId.equals(user.getUserId())) return true;
        return Boolean.TRUE.equals(jdbc.queryForObject(
            "select exists(select 1 from stir.negotiation where tenant_id=? and listing_id=? and initiator_id=?)",Boolean.class,
            listing.tenantId,listing.id,user.getUserId()));
    }
    public Page<ListingView> search(CurrentUser user, String q, String direction, String category, String resourceKind, String status, boolean mine, int page, int size) {
        UUID tenant=tenant();
        Specification<Listing> spec=(r,c,b)->b.equal(r.get("tenantId"),tenant);
        if(mine) { UUID owner=owner(user); spec=spec.and((r,c,b)->b.equal(r.get("ownerId"),owner)); }
        else { spec=spec.and((r,c,b)->b.isFalse(r.get("hiddenByModerator"))); }
        for(var filter : Map.of("direction",Objects.toString(direction,""),"category",Objects.toString(category,""),"resourceKind",Objects.toString(resourceKind,""),"status",Objects.toString(status,"")).entrySet()) {
            if(!filter.getValue().isBlank()) spec=spec.and((r,c,b)->b.equal(r.get(filter.getKey()),filter.getValue()));
        }
        if(q!=null && !q.isBlank()) {
            String pattern="%"+q.toLowerCase(Locale.ROOT).replace("\\","\\\\").replace("%","\\%").replace("_","\\_")+"%";
            // Any language: a listing is found by the words of any of its translations too.
            spec=spec.and((r,c,b)->{
                var translated=c.subquery(UUID.class); var other=translated.from(Listing.class); var t=other.join("translations");
                translated.select(other.get("id")).where(b.equal(other.get("tenantId"),tenant),
                    b.or(b.like(b.lower(t.get("title")),pattern,'\\'),b.like(b.lower(t.get("description")),pattern,'\\')));
                return b.or(b.like(b.lower(r.get("title")),pattern,'\\'),b.like(b.lower(r.get("description")),pattern,'\\'),r.get("id").in(translated));
            });
        }
        var result=listings.findAll(spec,PageRequest.of(page,size,Sort.by(Sort.Order.desc("createdAt"),Sort.Order.asc("id"))));
        var names=displayNames(result.getContent().stream().map(row->row.ownerId).toList());
        var mainPhotos=mainPhotoIds(result.getContent().stream().map(row->row.id).toList());
        return result.map(row->ListingView.of(row,names.get(row.ownerId),mainPhotos.get(row.id),false));
    }
    private Map<UUID,UUID> mainPhotoIds(Collection<UUID> listingIds) {
        if(listingIds.isEmpty()) return Map.of();
        return attachments.findByTenantIdAndListingIdInAndPositionAndStatus(tenant(),listingIds,(short)0,"ACTIVE").stream()
            .collect(Collectors.toMap(a->a.listingId,a->a.id));
    }
    private Map<UUID,String> displayNames(Collection<UUID> ownerIds) {
        return profiles.findByTenantIdAndUserIdIn(tenant(),ownerIds).stream()
            .collect(Collectors.toMap(profile->profile.userId,profile->profile.displayName));
    }
    @RequiresIdentity(Operation.LISTING_PUBLISH)
    public Listing create(CurrentUser user, ListingRequest request) {
        if(request.version()!=null) throw new ResponseStatusException(BAD_REQUEST,"Version is assigned by server");
        var listing=new Listing(); listing.id=UUID.randomUUID(); listing.tenantId=tenant(); listing.ownerId=owner(user);
        listing.status="ACTIVE"; listing.createdAt=Instant.now(); apply(listing,request,true);
        listing=listings.saveAndFlush(listing);
        evidence.recorded(revisions.freeze(listing));
        return listing;
    }
    public Listing update(UUID id, CurrentUser user, ListingRequest request) {
        // Locked so that an edit and a negotiation being opened/accepted on this listing never interleave.
        var listing=listings.lockForUpdate(id,tenant()).orElseThrow(()->new ResponseStatusException(NOT_FOUND,"Listing not found"));
        if(!listing.ownerId.equals(owner(user))) throw new AccessDeniedException("Only the owner may change this listing");
        if(!"ACTIVE".equals(listing.status)) throw new ResponseStatusException(CONFLICT,"Listing is closed");
        checkVersion(listing,request.version());
        // The direction decides who pays whom (NegotiationService.accept). A counterparty negotiating
        // right now saw it; it cannot be reversed under them (NEGOTIATION_EXECUTION_INTEGRITY.md).
        if(!Objects.equals(listing.direction,request.direction()) && hasOpenNegotiations(listing))
            throw new ResponseStatusException(CONFLICT,"This listing has open negotiations; whether it offers or requests something cannot change until they are accepted or declined");
        apply(listing,request,false);
        listing=listings.saveAndFlush(listing);
        // Every edit is a new immutable revision - an earlier LISTING/WANTED observation still
        // points at its own revision, never at the mutable listing row, so editing never rewrites
        // what an earlier observation saw (MULTI_SOURCE_VALUE_EVIDENCE.md).
        evidence.recorded(revisions.freeze(listing));
        return listing;
    }
    public Listing close(UUID id, CurrentUser user, long version) {
        var listing=owned(id,user);
        if("CLOSED".equals(listing.status)) return listing;
        checkVersion(listing,version); listing.status="CLOSED"; listing.updatedAt=Instant.now(); return listings.saveAndFlush(listing);
    }
    private void applyDetails(Listing listing, ListingDetails details) {
        if(details.neededBy()!=null && !"WANTED".equals(listing.direction))
            throw new ResponseStatusException(BAD_REQUEST,"Only a need has a date by which it is needed");
        var flexible=dimensions(details.flexibleOn()); var firm=dimensions(details.firmOn());
        if(flexible!=null && firm!=null && !Collections.disjoint(Arrays.asList(flexible.split(",")),Arrays.asList(firm.split(","))))
            throw new ResponseStatusException(BAD_REQUEST,"A dimension cannot be both flexible and firm");
        listing.itemCondition=details.itemCondition(); listing.fulfilmentMode=details.fulfilmentMode();
        listing.includedItems=trimmed(details.includedItems()); listing.availableUntil=details.availableUntil();
        listing.availability=details.availability()==null?"AVAILABLE":details.availability();
        listing.neededBy=details.neededBy(); listing.flexibleOn=flexible; listing.firmOn=firm;
        listing.counterpartNote=trimmed(details.counterpartNote());
    }
    /** The default language and the other languages' text (MULTILINGUAL_LISTINGS.md): every translation is in
     * a language of its own, none is the default one, and translations need a stated default language. */
    private void applyLanguages(Listing listing, ListingRequest request) {
        var translations=request.translations()==null?List.<ListingTranslationRequest>of():request.translations();
        if(translations.size()>ListingTranslationRequest.MAX_TRANSLATIONS)
            throw new ResponseStatusException(BAD_REQUEST,"Too many translations");
        String defaultLocale=trimmed(request.defaultLocale());
        if(!translations.isEmpty() && defaultLocale==null)
            throw new ResponseStatusException(BAD_REQUEST,"Translations need the default language of the listing");
        var seen=new HashSet<String>();
        if(defaultLocale!=null) seen.add(defaultLocale);
        var rows=new ArrayList<ListingTranslation>();
        for(var translation : translations) {
            if(translation==null || translation.locale()==null || !translation.locale().matches(ListingTranslationRequest.LOCALE))
                throw new ResponseStatusException(BAD_REQUEST,"Unknown language");
            if(!seen.add(translation.locale()))
                throw new ResponseStatusException(BAD_REQUEST,"Each language appears once, and a translation is not in the default language");
            String title=trimmed(translation.title()), description=trimmed(translation.description());
            if(title==null || description==null) throw new ResponseStatusException(BAD_REQUEST,"A translation needs a title and a description");
            rows.add(new ListingTranslation(listing.tenantId,translation.locale(),title,description));
        }
        rows.sort(Comparator.comparing(row->row.locale));
        listing.defaultLocale=defaultLocale;
        listing.translations.clear(); listing.translations.addAll(rows);
    }
    /** Canonical form: distinct, in the fixed order of ListingDetails.DIMENSIONS, comma-separated. */
    static String dimensions(List<String> values) {
        if(values==null || values.isEmpty()) return null;
        var present=new HashSet<>(values);
        var ordered=Arrays.stream(ListingDetails.DIMENSIONS.split("[|]")).filter(present::contains).toList();
        return ordered.isEmpty()?null:String.join(",",ordered);
    }
    private static String trimmed(String value) { return value==null || value.isBlank() ? null : value.trim(); }
    private boolean hasOpenNegotiations(Listing listing) {
        return Boolean.TRUE.equals(jdbc.queryForObject(
            "select exists(select 1 from stir.negotiation where tenant_id=? and listing_id=? and status='OPEN')",Boolean.class,listing.tenantId,listing.id));
    }
    private Listing owned(UUID id, CurrentUser user) {
        var listing=entity(id);
        if(!listing.ownerId.equals(owner(user))) throw new AccessDeniedException("Only the owner may change this listing");
        return listing;
    }
    private void checkVersion(Listing listing, Long version) {
        if(version==null || listing.version!=version) throw new ResponseStatusException(CONFLICT,"Listing changed; reload before editing");
    }
    private void apply(Listing listing, ListingRequest request, boolean creating) {
        var catalogs=catalogs();
        if(!catalogs.get("categories").contains(request.category()) || !catalogs.get("resourceKinds").contains(request.resourceKind()))
            throw new ResponseStatusException(BAD_REQUEST,"Unknown category or resource kind");
        if(request.referenceDefinitionId()!=null && !Boolean.TRUE.equals(jdbc.queryForObject(
            "select exists(select 1 from stir.reference_definition where tenant_id=? and id=?)",Boolean.class,tenant(),request.referenceDefinitionId())))
            throw new ResponseStatusException(BAD_REQUEST,"Unknown reference definition");
        listing.referenceDefinitionId=request.referenceDefinitionId();
        listing.direction=request.direction(); listing.title=request.title().trim(); listing.description=request.description().trim();
        listing.category=request.category(); listing.resourceKind=request.resourceKind();
        listing.location=request.location()==null?null:request.location().trim();
        // The owner's own ask/want - opt-in, never "what the market accepts" (MULTI_SOURCE_VALUE_EVIDENCE.md).
        listing.indicativeAmount=request.indicativeAmount(); listing.indicativeQuantity=request.indicativeQuantity();
        listing.indicativeUnitLabel=request.indicativeUnitLabel()==null?null:request.indicativeUnitLabel().trim();
        listing.indicativeUnitRef=request.indicativeUnitRef();
        listing.shareReferenceObservation=request.shareReferenceObservation();
        // An update without details keeps the current ones: a catalog contract v1 client does not know
        // them and must not erase, say, the counterpart note by editing a title.
        if(creating || request.details()!=null) applyDetails(listing,request.detailsOrNone());
        // Likewise, an update that states no languages keeps the current ones.
        if(creating || request.defaultLocale()!=null || request.translations()!=null) applyLanguages(listing,request);
        if(!"WANTED".equals(listing.direction)) listing.neededBy=null;
        listing.updatedAt=Instant.now();
    }
}
