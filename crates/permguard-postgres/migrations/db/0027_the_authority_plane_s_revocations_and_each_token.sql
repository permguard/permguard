INSERT INTO permguard_authority_revisions (store, revision) VALUES ('revocations', 0);
ALTER TABLE permguard_authority_tokens ADD COLUMN serial text;
CREATE INDEX permguard_authority_tokens_key ON permguard_authority_tokens (key);
