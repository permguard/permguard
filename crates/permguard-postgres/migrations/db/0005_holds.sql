CREATE TABLE permguard_holds (
    id text PRIMARY KEY,
    resource text NOT NULL,
    owner text NOT NULL,
    reason text NOT NULL,
    created_at bigint NOT NULL,
    expires_at bigint,
    review_at bigint,
    operation text
);
