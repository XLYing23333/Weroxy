ALTER TABLE legacy_forwards ADD COLUMN source_addresses TEXT NOT NULL DEFAULT '';
ALTER TABLE weroxy_forwards ADD COLUMN source_addresses TEXT NOT NULL DEFAULT '';
