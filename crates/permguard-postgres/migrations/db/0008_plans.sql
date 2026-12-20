CREATE TABLE permguard_plans (
    principal text NOT NULL,
    plan_id text NOT NULL,
    record text NOT NULL,
    expires bigint NOT NULL,
    consumed boolean NOT NULL,
    PRIMARY KEY (principal, plan_id)
);
CREATE INDEX permguard_plans_id ON permguard_plans (plan_id);
