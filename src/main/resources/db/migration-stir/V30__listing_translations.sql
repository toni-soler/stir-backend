-- V30: a listing in several languages (MULTILINGUAL_LISTINGS.md).
--
-- stir.listing keeps its title and description: they are the listing's text in its default language
-- (default_locale; NULL for listings published before this migration, whose language was never stated).
-- listing_translation holds the same text in other languages, written only by the listing's owner through
-- ListingService. A reader whose language has no translation reads the default text. Translations are
-- not part of listing_revision: revisions freeze the comparable properties that feed reference evidence,
-- and a translation only restates the default text.
ALTER TABLE stir.listing ADD COLUMN default_locale varchar(10)
 CHECK (default_locale IS NULL OR default_locale ~ '^[a-z]{2,3}(-[A-Z]{2})?$');

CREATE TABLE stir.listing_translation (
 tenant_id uuid NOT NULL, listing_id uuid NOT NULL,
 locale varchar(10) NOT NULL CHECK (locale ~ '^[a-z]{2,3}(-[A-Z]{2})?$'),
 title varchar(160) NOT NULL CHECK (btrim(title) <> ''),
 description varchar(8000) NOT NULL CHECK (btrim(description) <> ''),
 PRIMARY KEY (listing_id, locale),
 FOREIGN KEY (tenant_id, listing_id) REFERENCES stir.listing(tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX listing_translation_tenant ON stir.listing_translation(tenant_id, listing_id);

ALTER TABLE stir.listing_translation ENABLE ROW LEVEL SECURITY;
ALTER TABLE stir.listing_translation FORCE ROW LEVEL SECURITY;
CREATE POLICY listing_translation_tenant ON stir.listing_translation FOR ALL TO idax_app, idax_admin
 USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
 WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON stir.listing_translation TO idax_app, idax_admin;
